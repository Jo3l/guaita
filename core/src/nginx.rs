// SPDX-License-Identifier: GPL-3.0-only
//! nginx configuration generator and applier.
//!
//! Mandatory pipeline: render to `.tmp` -> `nginx -t` on the whole file -> atomic `rename`
//! -> reload. If anything fails, the previous configuration is kept, the error is returned
//! to the panel and the offending host is flagged; the proxy is never left half-applied.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::hosts::{
    CountryAction, CountryMode, CountryPolicy, DEFAULT_MAX_BODY_KIB, ForwardedHostMode, Header,
    Host, LocationAccess, OriginMode, ResponseMode, UpstreamOptions,
};
use crate::logging::LogPrefs;

/// System CA bundle inside the runtime image (Debian bookworm). nginx needs an explicit
/// trust store to verify an `https://` upstream.
const CA_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Timeouts and TLS handling for one upstream, ready to indent into a location.
fn upstream_option_lines(options: &UpstreamOptions, target: &str, indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    if options.connect_timeout_ms > 0 {
        out.push(format!(
            "{indent}proxy_connect_timeout {}ms;",
            options.connect_timeout_ms
        ));
    }
    // WebSockets need a long read timeout; 0 means the 1 h default Guaita has always used.
    let read = if options.read_timeout_ms > 0 {
        options.read_timeout_ms
    } else {
        3_600_000
    };
    out.push(format!("{indent}proxy_read_timeout {read}ms;"));
    if options.send_timeout_ms > 0 {
        out.push(format!(
            "{indent}proxy_send_timeout {}ms;",
            options.send_timeout_ms
        ));
    }
    if target.trim().starts_with("https://") {
        out.push(format!("{indent}proxy_ssl_server_name on;"));
        if options.verify_tls {
            out.push(format!("{indent}proxy_ssl_verify on;"));
            out.push(format!(
                "{indent}proxy_ssl_trusted_certificate {CA_BUNDLE};"
            ));
        } else {
            out.push(format!("{indent}proxy_ssl_verify off;"));
        }
        if !options.sni.is_empty() {
            out.push(format!("{indent}proxy_ssl_name {};", options.sni));
        }
    }
    out
}

/// The advanced snippet is the operator's own nginx. When it already sets the body limit the render
/// must not add a second one — nginx answers `directive is duplicate` and the whole apply fails —
/// and that line is exactly where somebody would have put the workaround for the old 1 MiB default.
fn snippet_sets_body_limit(snippet: &str) -> bool {
    snippet.lines().any(|line| {
        let line = line.trim_start();
        !line.starts_with('#') && line.starts_with("client_max_body_size")
    })
}

/// `client_max_body_size` for a host or a location. 0 means `default_kib`: the product default for
/// a host (10 MiB, because nginx's 1 MiB rejects an ordinary upload) and *nothing at all* for a
/// location, which then inherits the `server` block's value instead of overriding it.
fn body_limit_lines(options: &UpstreamOptions, default_kib: u64, indent: &str) -> Vec<String> {
    let kib = if options.max_body_kib == 0 {
        default_kib
    } else {
        options.max_body_kib
    };
    if kib == 0 {
        return Vec::new();
    }
    vec![format!("{indent}client_max_body_size {kib}k;")]
}

/// Extra request headers (proxy_set_header / grpc_set_header). Values are quoted so spaces work.
fn request_header_lines(headers: &[Header], directive: &str, indent: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|header| !header.response)
        .map(|header| format!("{indent}{directive} {} \"{}\";", header.name, header.value))
        .collect()
}

/// Extra response headers. `always` makes them apply to errors as well.
fn response_header_lines(headers: &[Header], indent: &str) -> Vec<String> {
    headers
        .iter()
        .filter(|header| header.response)
        .map(|header| {
            format!(
                "{indent}add_header {} \"{}\" always;",
                header.name, header.value
            )
        })
        .collect()
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct State {
    pub generation: u64,
    pub last_error: Option<String>,
    pub last_applied_ms: Option<u64>,
    pub server_blocks: usize,
    /// Active IPs in the edge `geo` map.
    pub banned_ips: usize,
    pub version: Option<String>,
    pub running: bool,
    pub conf_path: String,
    /// Per-host error (`id` -> message), cleared once the configuration is valid again.
    pub host_errors: HashMap<String, String>,
    /// Generation the running master should be serving after the last reload. `None` when no
    /// reload was issued (nginx stopped, or the save never got that far).
    pub expected_version: Option<String>,
    /// What the running master answered when asked. Equal to `expected_version` once the reload
    /// took effect; `None` while it is still the previous configuration.
    pub served_version: Option<String>,
    /// Why the running master is not serving the expected generation: a reload can be refused at
    /// run time while the file is perfectly valid (`nginx -t` cannot see a port already bound or a
    /// certificate that will not load).
    pub reload_error: Option<String>,
}

/// Line range of the generated file covered by a host's snippet.
struct Span {
    start: usize,
    end: usize,
    host_id: String,
    hostname: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PreflightFailure {
    pub host_id: String,
    pub hostname: String,
    pub error: String,
}

pub struct NginxConfig {
    pub conf_path: PathBuf,
    pub admin_port: u16,
    pub api_port: u16,
    pub panel_port: u16,
    /// Pre-built static panel. `None` = proxy to the Nuxt dev server.
    panel_dir: Option<PathBuf>,
    /// Data root: `logs/` and `nginx/tmp/` hang from here. Without it the render cannot
    /// point somewhere else (`GUAITA_DATA_DIR`) or be validated outside a real install.
    data_dir: PathBuf,
    /// Public ports, mutable at runtime from Networking.
    hosts_port: AtomicU16,
    https_port: AtomicU16,
    certs_dir: PathBuf,
    /// Root nginx serves for ACME challenges.
    acme_root: PathBuf,
    socket: PathBuf,
    state: Mutex<State>,
    /// Network guards from Networking: never-block addresses, trusted proxies and hidden
    /// gateways. Kept here so the render sees them without changing its signature.
    guards: RwLock<crate::net::RenderGuards>,
}

/// `http://host:port` → `host:port`, which is what nginx accepts in an `upstream`
/// block `server`. A `unix:` one is left as is.
fn upstream_server(url: &str) -> String {
    let url = url.trim();
    if url.starts_with("unix:") {
        return url.to_string();
    }
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest).to_string()
}

/// `http://app:3000` or `http://app:3000/`: a target with no path to lose in the `upstream` block.
fn authority_only(url: &str) -> bool {
    let url = url.trim();
    if url.starts_with("unix:") {
        return false;
    }
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    match rest.split_once('/') {
        Some((_, after)) => after.is_empty(),
        None => true,
    }
}

/// Does nginx reach this host through an `upstream` block? That is what makes `keepalive`
/// possible; `proxy_pass <url>` opens a connection per request. A host with a path in its
/// target keeps the direct form (`server 10.0.0.5:3000` cannot carry it), and gRPC and the
/// inspected hosts do not go through here at all.
fn poolable(host: &Host) -> bool {
    host.response == ResponseMode::Proxy
        && !host.inspect
        && !host.grpc
        && !host.targets().is_empty()
        && host
            .targets()
            .iter()
            .all(|target| authority_only(&target.url))
}

/// The app's own address: the scheme and authority of its target (`http://127.0.0.1:3000`).
/// `None` for a `unix:` socket, which has no authority to show the app.
fn upstream_origin(target: &str) -> Option<String> {
    let (scheme, rest) = target.trim().split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.is_empty() {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// `Host` and `Origin` for the app. `external` (the default) leaves both as the browser sent them. `internal` sends the app's own address in both: apps compare
/// them, and code-server answers 403 to the WebSocket handshake when they differ. `custom`
/// overrides only `Origin`, and an empty value removes the header.
fn origin_lines(host: &Host, target: &str, var: Option<&str>, indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    match host.origin.mode {
        OriginMode::Internal => match (upstream_origin(target), var) {
            (Some(origin), Some(var)) => {
                out.push(format!(
                    "{indent}proxy_set_header Host              {};",
                    upstream_server(&origin)
                ));
                // A request without Origin does not get one: a server-to-server call is not
                // a browser and the app would treat it as cross-site.
                out.push(format!(
                    "{indent}proxy_set_header Origin            ${var};"
                ));
            }
            // Nothing to point at: the app keeps seeing the public host.
            _ => out.push(format!(
                "{indent}proxy_set_header Host              $http_host;"
            )),
        },
        OriginMode::External => {
            // `$http_host`, not `$host`: the port travels too, or a site published on a port
            // other than 443 would disagree with the browser's own Origin.
            out.push(format!(
                "{indent}proxy_set_header Host              $http_host;"
            ))
        }
        OriginMode::Custom => {
            out.push(format!(
                "{indent}proxy_set_header Host              $http_host;"
            ));
            let value = host.origin.value.trim();
            if value.is_empty() {
                out.push(format!("{indent}proxy_set_header Origin            \"\";"));
            } else {
                out.push(format!(
                    "{indent}proxy_set_header Origin            {value};"
                ));
            }
        }
    }
    out
}

/// `X-Forwarded-Host` for the app. A trusted-proxy app resolves the host from `Forwarded`, then
/// `X-Forwarded-Host` and only then `Host`, so this line has to agree with the pair above:
/// announcing the public name over an internal `Host` and `Origin` is what makes code-server
/// reject every upgrade with an empty 403 while the page still loads.
fn forwarded_host_lines(host: &Host, target: &str, indent: &str) -> Vec<String> {
    let value = match host.forwarded_host.mode {
        ForwardedHostMode::Client => "$http_host".to_string(),
        ForwardedHostMode::Internal => match upstream_origin(target) {
            Some(origin) => upstream_server(&origin),
            None => "$http_host".to_string(),
        },
        ForwardedHostMode::Custom => {
            let value = host.forwarded_host.value.trim();
            if value.is_empty() {
                "\"\"".to_string()
            } else {
                value.to_string()
            }
        }
    };
    vec![format!(
        "{indent}proxy_set_header X-Forwarded-Host  {value};"
    )]
}

impl NginxConfig {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        conf_path: PathBuf,
        socket: PathBuf,
        admin_port: u16,
        api_port: u16,
        panel_port: u16,
        panel_dir: Option<PathBuf>,
        data_dir: PathBuf,
        hosts_port: u16,
        https_port: u16,
        certs_dir: PathBuf,
        acme_root: PathBuf,
    ) -> Self {
        Self {
            conf_path,
            admin_port,
            api_port,
            panel_port,
            panel_dir,
            data_dir,
            hosts_port: AtomicU16::new(hosts_port),
            https_port: AtomicU16::new(https_port),
            certs_dir,
            acme_root,
            socket,
            state: Mutex::new(State::default()),
            guards: RwLock::new(crate::net::RenderGuards::default()),
        }
    }

    /// Replaces the network guards used by the next render.
    pub fn set_guards(&self, guards: crate::net::RenderGuards) {
        if let Ok(mut slot) = self.guards.write() {
            *slot = guards;
        }
    }

    /// Current public ports (HTTP, HTTPS).
    pub fn public_ports(&self) -> (u16, u16) {
        (
            self.hosts_port.load(Ordering::Relaxed),
            self.https_port.load(Ordering::Relaxed),
        )
    }

    /// Changes the public ports; the caller must re-apply the configuration.
    pub fn set_public_ports(&self, hosts_port: u16, https_port: u16) {
        self.hosts_port.store(hosts_port, Ordering::Relaxed);
        self.https_port.store(https_port, Ordering::Relaxed);
    }

    pub fn status(&self) -> State {
        let mut state = self.state.lock().unwrap().clone();
        state.version = nginx_version();
        state.conf_path = self.conf_path.display().to_string();
        state.running = self.pid_path().exists();
        state
    }

    /// `geo` map with the banned IPs. It lives next to `nginx.conf` and is regenerated in batches.
    pub fn bans_map_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("bans.map"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/bans.map"))
    }

    /// `geo` map with the addresses serving a challenge. In memory in the core, written to disk
    /// only so nginx can read it: same batch, same reload.
    pub fn challenge_map_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("challenge.map"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/challenge.map"))
    }

    /// `geo` map with the client's country. The ranges come from the table the operator loads and
    /// only the codes some host asks for are written; the file must exist before `nginx -t` reads
    /// the `include`, so an empty one is always left behind.
    pub fn countries_map_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("countries.map"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/countries.map"))
    }

    /// `map` keys with the visitor ids serving a challenge. Same pipeline as the IP maps: written
    /// in batches, `nginx -t` before the rename and one reload for all of them.
    pub fn challenges_vid_map_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("challenges_vid.map"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/challenges_vid.map"))
    }

    /// IPs with their own entry in the map (comment headers and blank lines do not count).
    fn bans_map_count(&self) -> usize {
        std::fs::read_to_string(self.bans_map_path())
            .map(|text| {
                text.lines()
                    .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
                    .count()
            })
            .unwrap_or(0)
    }

    /// The map `include` fails if the file is missing: it is created empty before the first test.
    fn ensure_bans_map(&self) {
        let path = self.bans_map_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        if !path.exists() {
            let _ = std::fs::write(&path, bans_map_text(&[]));
        }
        let path = self.challenges_vid_map_path();
        if !path.exists() {
            let _ = std::fs::write(&path, challenged_vid_map_text(&[]));
        }
        let path = self.challenge_map_path();
        if !path.exists() {
            let _ = std::fs::write(&path, challenge_map_text(&[]));
        }
    }

    fn pid_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/nginx.pid"))
    }

    /// Renders the full configuration and records where each host's snippet lands.
    fn render(&self, hosts: &[Host]) -> (String, Vec<Span>) {
        self.render_with(hosts, None, &[], &LogPrefs::default(), &Default::default())
    }

    /// Directory of the `htpasswd` files nginx reads for `auth_basic`.
    /// `logs/` of the data root: the access_log and error_log live there.
    /// `status.sock`: nginx publishes its own counters (`stub_status`) there for the
    /// monitoring page. A Unix socket and not a port: nothing to expose, and only the core
    /// can open it.
    pub fn status_sock_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("status.sock"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/status.sock"))
    }

    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// `nginx/tmp/`: the nginx temp_paths. They must exist before `nginx -t`.
    fn tmp_dir(&self) -> PathBuf {
        self.data_dir.join("nginx").join("tmp")
    }

    /// `nginx/client-ca/`: the CA bundles that validate client certificates (mTLS).
    pub fn client_ca_dir(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("client-ca"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/client-ca"))
    }

    fn client_ca_path(&self, host_id: &str) -> PathBuf {
        self.client_ca_dir().join(format!("{host_id}.pem"))
    }

    /// Writes the CA bundles before `nginx -t`: a missing file fails the whole configuration.
    fn sync_client_cas(&self, hosts: &[Host]) -> Result<(), String> {
        let dir = self.client_ca_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        for host in hosts.iter().filter(|host| host.client_tls.enabled()) {
            let path = self.client_ca_path(&host.id);
            let pem = host.client_tls.ca_pem.trim();
            if std::fs::read_to_string(&path).unwrap_or_default() != pem {
                std::fs::write(&path, pem).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub fn access_dir(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("access"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/access"))
    }

    fn render_with(
        &self,
        hosts: &[Host],
        access: Option<&crate::access::AccessStore>,
        streams: &[crate::streams::StreamProxy],
        logging: &LogPrefs,
        tunnel: &crate::tunnel::TunnelPrefs,
    ) -> (String, Vec<Span>) {
        let guards = self
            .guards
            .read()
            .map(|slot| slot.clone())
            .unwrap_or_default();
        let socket = self.socket.display().to_string();
        let pid = self
            .conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid").display().to_string())
            .unwrap_or_else(|| "/data/nginx/nginx.pid".to_string());

        let mut lines: Vec<String> = Vec::new();
        macro_rules! line {
            ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
        }

        line!("# generated by guaita — do not edit by hand");
        line!("worker_processes 1;");
        if logging.error {
            line!(
                "error_log {} warn;",
                self.log_dir().join("nginx-error.log").display()
            );
        } else {
            // nginx has no `error_log off`: /dev/null is the documented way to drop it.
            line!("error_log /dev/null warn;");
        }
        line!("pid {pid};");
        line!("");
        line!("events {{ worker_connections 1024; }}");
        line!("");
        line!("http {{");
        line!("    include /etc/nginx/mime.types;");
        line!("    default_type application/octet-stream;");
        if logging.access {
            // `$host` goes first so the panel can show one host's lines without guessing: this is
            // the name the client asked for, before any redirect. The rest is `combined` plus the
            // request time.
            line!(
                "    log_format guaita_access '$host $remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent $request_time \"$http_referer\" \"$http_user_agent\"';"
            );
            line!(
                "    access_log {} guaita_access;",
                self.log_dir().join("nginx-access.log").display()
            );
        }
        if logging.traffic {
            // Second log for the traffic history: one line per request, no bodies. JSON so a
            // path with spaces or quotes cannot shift the fields; `escape=json` escapes the
            // variables, not the line, so the quotes around them are ours.
            line!(
                "    log_format guaita escape=json '{{\"ts\":$msec,\"host\":\"$host\",\"status\":$status,\"bytes\":$body_bytes_sent,\"in\":$request_length,\"rt\":$request_time,\"ut\":\"$upstream_response_time\",\"method\":\"$request_method\",\"uri\":\"$uri\",\"ip\":\"$remote_addr\",\"proto\":\"$server_protocol\",\"tls\":\"$ssl_protocol\",\"us\":\"$upstream_status\",\"ua\":\"$http_user_agent\",\"qs\":\"$args\",\"vid\":\"$cookie_guaita_vid\",\"ref\":\"$http_referer\",\"user\":\"$remote_user\",\"conn\":\"$connection\"}}';"
            );
            line!(
                "    access_log {} guaita;",
                self.log_dir().join("nginx-traffic.log").display()
            );
        }
        if !logging.access && !logging.traffic {
            // Without this nginx falls back to the image default `logs/access.log`.
            line!("    access_log off;");
        }
        line!("    server_tokens off;");
        // The panel may be reached directly on its port, or through a host that proxies to it
        // (`proxy_pass http://127.0.0.1:<admin port>`). Inside that second hop `$scheme` is always
        // http, so the original protocol comes in the header the outer host sets; and a relative
        // Location would be rewritten by the outer `proxy_redirect` with the upstream address,
        // sending the browser to http://<lan-ip>:<port>/. Both redirects are absolute for that.
        line!("    map $http_x_forwarded_proto $guaita_proto {{");
        line!("        default $http_x_forwarded_proto;");
        line!("        \"\"      $scheme;");
        line!("    }}");
        // The panel may be reached through a host that proxies to this admin port. That host
        // rewrites `Host` according to its `origin` setting (`internal` sends the app's own
        // address), so the name the browser used travels in `X-Forwarded-Host`. The core needs
        // it: a passkey belongs to an origin, and an IP is never one.
        line!("    map $http_x_forwarded_host $guaita_public_host {{");
        line!("        default $http_x_forwarded_host;");
        line!("        \"\"      $http_host;");
        line!("    }}");
        line!("    map $guaita_public_host $guaita_host {{");
        line!("        default $guaita_public_host;");
        line!("        \"\"      $host:$server_port;");
        line!("    }}");
        if tunnel.active() {
            // Cloudflare Tunnel: cloudflared is the only client on this address, so the visitor
            // IP travels in its header and nginx must trust it from there and nowhere else.
            line!("    set_real_ip_from {};", tunnel.source);
            line!("    real_ip_header CF-Connecting-IP;");
        } else if !guards.trusted_proxies.is_empty() {
            // An operator-declared proxy in front (Cloudflare without the tunnel, another
            // reverse proxy): only these addresses may tell nginx who the visitor is.
            for prefix in &guards.trusted_proxies {
                line!("    set_real_ip_from {prefix};");
            }
            line!("    real_ip_header X-Forwarded-For;");
            line!("    real_ip_recursive on;");
        }
        if hosts.iter().any(|host| host.enabled && host.tls) {
            line!("    ssl_protocols TLSv1.2 TLSv1.3;");
            line!("    ssl_session_cache shared:SSL:10m;");
            line!("    ssl_session_timeout 10m;");
        }
        if hosts
            .iter()
            .any(|host| host.enabled && host.tls && host.ocsp)
        {
            // OCSP stapling needs a resolver: nginx queries the issuer's OCSP.
            line!("    resolver 1.1.1.1 9.9.9.9 valid=300s;");
            line!("    resolver_timeout 5s;");
        }
        line!("    sendfile on;");
        for name in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
            line!(
                "    {}_temp_path {};",
                name,
                self.tmp_dir().join(name).display()
            );
        }
        line!("");
        // Keep-alive towards the app: nginx only reuses a connection when the request does not
        // carry `Connection: close`, and setting the header to an empty value leaves it out.
        // WebSocket and other upgrades still travel as `upgrade`.
        line!("    map $http_upgrade $connection_upgrade {{");
        line!("        default upgrade;");
        line!("        ''      \"\";");
        line!("    }}");
        line!("");
        // Edge blocklist: the core answers 403 too, this cuts traffic before it gets there.
        line!("    # active bans — regenerated in batches and reloaded with debounce");
        line!("    geo $guaita_blocked {{");
        line!("        default 0;");
        line!("        include {};", self.bans_map_path().display());
        line!("    }}");
        line!("    # visitor identity: the id inside the signed cookie. Limits and the challenge");
        line!("    # map read it; the signature and the client binding are checked by the core");
        line!("    map $cookie_guaita_vid $guaita_profile_id {{");
        line!("        default \"\";");
        // The capture cannot be called `pid`: nginx already has a `$pid` variable and the
        // duplicate makes the whole config fail.
        line!(
            "        \"~^v2\\.(?<guaita_vid>[0-9a-f]{{32}})\\.[0-9a-f]{{16}}\\.[0-9a-f]{{16}}$\" $guaita_vid;"
        );
        line!("    }}");
        line!(
            "    # addresses and visitors on a challenge instead of a ban (a shared NAT is innocent)"
        );
        line!("    geo $guaita_challenged {{");
        line!("        default 0;");
        line!("        include {};", self.challenge_map_path().display());
        line!("    }}");
        line!("    map $guaita_profile_id $guaita_challenged_vid {{");
        line!("        default 0;");
        line!(
            "        include {};",
            self.challenges_vid_map_path().display()
        );
        line!("    }}");
        line!("");

        // The panel's own host (deployment.md's HTTPS recipe) is the operator's way back in, but
        // only from the local networks: an internet address that got itself banned keeps the door
        // shut there too, or the exemption would leave the sign-in open to whoever got blocked.
        let panel_hosts = hosts
            .iter()
            .any(|host| host.enabled && host.serves_panel(self.admin_port));
        // Also what keeps the local networks out of the per-visitor limit: the allowlist wins
        // there too, or the operator's own browser would be the first one counted.
        let profile_limits = hosts
            .iter()
            .any(|host| host.enabled && host.limits.profile_rates());
        let any_local_rates = hosts.iter().any(|host| host.enabled && host.limits.rates());
        let need_local = panel_hosts
            || profile_limits
            || any_local_rates
            || !guards.never_block.is_empty()
            || !guards.hidden.is_empty();
        if need_local {
            if panel_hosts {
                line!("    # local networks: the only place a ban does not reach the panel host");
            } else if profile_limits {
                line!("    # local networks: never counted by the per-visitor limits");
            }
            line!("    # local networks and never-block addresses; hidden gateways are strangers");
            line!("    geo $guaita_local {{");
            line!("        default 0;");
            line!("        127.0.0.0/8 1;");
            line!("        ::1/128 1;");
            line!("        10.0.0.0/8 1;");
            line!("        172.16.0.0/12 1;");
            line!("        192.168.0.0/16 1;");
            line!("        fe80::/10 1;");
            line!("        fc00::/7 1;");
            for entry in &guards.hidden {
                line!("        {entry} 0;");
            }
            for entry in &guards.never_block {
                line!("        {entry} 1;");
            }
            line!("    }}");
        }
        if !guards.never_block.is_empty() {
            line!("    geo $guaita_never_block {{");
            line!("        default 0;");
            for entry in &guards.never_block {
                line!("        {entry} 1;");
            }
            line!("    }}");
            // A never-block address skips bans and challenges on every host. The panel host
            // already composes with `$guaita_local`.
            for (source, target) in [
                ("guaita_blocked", "guaita_blocked_eff"),
                ("guaita_challenged", "guaita_challenged_eff"),
            ] {
                line!("    map \"${source}:$guaita_never_block\" ${target} {{");
                line!("        default ${source};");
                line!("        \"1:1\" 0;");
                line!("    }}");
            }
            // The visitor challenge is keyed by the cookie id, so the address exemption is
            // composed separately: a never-block address is not challenged either.
            line!(
                "    map \"$guaita_challenged_vid:$guaita_never_block\" $guaita_challenged_vid_eff {{"
            );
            line!("        default $guaita_challenged_vid;");
            line!("        \"1:1\" 0;");
            line!("    }}");
        }
        if panel_hosts {
            line!("    map \"$guaita_blocked:$guaita_local\" $guaita_panel_blocked {{");
            line!("        default 0;");
            line!("        \"1:0\"   1;");
            line!("    }}");
            line!("    map \"$guaita_challenged:$guaita_local\" $guaita_panel_challenged {{");
            line!("        default 0;");
            line!("        \"1:0\"   1;");
            line!("    }}");
            line!(
                "    map \"$guaita_challenged_vid:$guaita_local\" $guaita_panel_challenged_vid {{"
            );
            line!("        default 0;");
            line!("        \"1:0\"   1;");
            line!("    }}");
            line!("");
        }

        // Per-host limits. The key is empty for loopback and private ranges, and nginx does not
        // account for an empty key: the allowlist wins, as it does for the rules engine.
        if hosts.iter().any(|host| host.enabled && host.limits.rates()) {
            line!(
                "    # request limits — local networks and never-block addresses are never counted"
            );
            line!(
                "    # IPv6 clients count by /64: rotating inside the prefix does not reset the limit"
            );
            line!("    map $remote_addr $guaita_client_key {{");
            line!("        \"~^::ffff:([0-9.]+)$\" $1;");
            line!("        \"~^((?:[0-9a-fA-F]{{1,4}}:){{3}}[0-9a-fA-F]{{1,4}}):\" $1;");
            line!(
                "        \"~^([0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}})::\" $1:0;"
            );
            line!("        \"~^([0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}})::\" $1:0:0;");
            line!("        \"~^([0-9a-fA-F]{{1,4}})::\" $1:0:0:0;");
            line!("        \"~^::\" 0:0:0:0;");
            line!("        default $remote_addr;");
            line!("    }}");
            line!("    map $guaita_local $guaita_limit_key {{");
            line!("        1 \"\";");
            line!("        default $guaita_client_key;");
            line!("    }}");
            for host in hosts
                .iter()
                .filter(|host| host.enabled && host.limits.rates())
            {
                if host.limits.rps > 0 {
                    line!(
                        "    limit_req_zone $guaita_limit_key zone=guaita_rl_{}:10m rate={}r/s;",
                        host.id,
                        host.limits.rps
                    );
                }
                if host.limits.connections > 0 {
                    line!(
                        "    limit_conn_zone $guaita_limit_key zone=guaita_cl_{}:10m;",
                        host.id
                    );
                }
            }
            line!("");
        }
        if profile_limits {
            // The cookie names who is asking; the address only says where the NAT is. An empty
            // key (no cookie yet, or a local address) is not counted by nginx at all.
            line!("    # request limits per visitor — a shared address is not one client");
            line!("    map \"$guaita_local:$guaita_profile_id\" $guaita_profile_limit_key {{");
            line!("        default \"\";");
            line!("        \"~^0:.+$\" $guaita_profile_id;");
            line!("    }}");
            for host in hosts
                .iter()
                .filter(|host| host.enabled && host.limits.profile_rates())
            {
                if host.limits.profile_rps > 0 {
                    line!(
                        "    limit_req_zone $guaita_profile_limit_key zone=guaita_prl_{}:10m rate={}r/s;",
                        host.id,
                        host.limits.profile_rps
                    );
                }
                if host.limits.profile_connections > 0 {
                    line!(
                        "    limit_conn_zone $guaita_profile_limit_key zone=guaita_pcl_{}:10m;",
                        host.id
                    );
                }
            }
            line!("");
        }

        // Origin seen by the app, per host (`internal` mode). The empty key leaves a request
        // that arrived without Origin without one: that is not a browser, and the app would
        // read it as cross-site. The variable is numbered: a host id carries hyphens and an
        // nginx variable name cannot.
        let origin_hosts: Vec<(&Host, String)> = hosts
            .iter()
            .filter(|host| {
                host.enabled
                    && host.response == ResponseMode::Proxy
                    && host.origin.mode == OriginMode::Internal
            })
            .filter_map(|host| {
                let target = host
                    .targets()
                    .first()
                    .map(|target| target.url.clone())
                    .unwrap_or_else(|| host.upstream.clone());
                upstream_origin(&target).map(|origin| (host, origin))
            })
            .collect();
        let mut origin_vars: HashMap<&str, String> = HashMap::new();
        if !origin_hosts.is_empty() {
            line!("    # Origin presented to the app — each host's own address");
            for (index, (host, origin)) in origin_hosts.iter().enumerate() {
                let var = format!("guaita_origin_{index}");
                line!("    map $http_origin ${var} {{");
                line!("        \"\"      \"\";");
                line!("        default {origin};");
                line!("    }}");
                origin_vars.insert(host.id.as_str(), var);
            }
            line!("");
        }

        // Who is let in, by country. One `geo` for everybody — the map only carries the codes some
        // host asks for — and a pair of `map`s per policy: a policy is a decision, not a lookup.
        // A host may carry several (block one list, challenge another), so the variables are
        // numbered twice: a host id has hyphens and an nginx variable cannot.
        let country_hosts: Vec<(&Host, Vec<(&CountryPolicy, String)>)> = hosts
            .iter()
            .filter(|host| host.enabled)
            .enumerate()
            .map(|(index, host)| {
                let policies = host
                    .countries
                    .iter()
                    .filter(|policy| policy.active())
                    .enumerate()
                    .map(|(slot, policy)| (policy, format!("guaita_country_{index}_{slot}")))
                    .collect::<Vec<_>>();
                (host, policies)
            })
            .filter(|(_, policies)| !policies.is_empty())
            .collect();
        if !country_hosts.is_empty() {
            line!("    # client country, from the range table the core writes");
            line!("    geo $guaita_country {{");
            line!("        default \"\";");
            line!("        include {};", self.countries_map_path().display());
            line!("    }}");
            // A certificate authority validates from wherever it likes: the ACME path can never
            // fall under the country policy, or an allow-list would break every renewal.
            line!("    map $request_uri $guaita_acme_path {{");
            line!("        default 0;");
            line!("        ~^/\\.well-known/acme-challenge/ 1;");
            line!("    }}");
            for (_, policies) in &country_hosts {
                for (policy, var) in policies {
                    line!("    map $guaita_country ${var}_hit {{");
                    match policy.mode {
                        CountryMode::Allow => {
                            // Fail closed: an address the table does not cover is outside the list.
                            line!("        default 1;");
                            for code in &policy.list {
                                line!("        {} 0;", code.trim().to_uppercase());
                            }
                        }
                        CountryMode::Block => {
                            // Fail open, so the ACME composition below can still ask for the path.
                            line!("        default 0;");
                            for code in &policy.list {
                                line!("        {} 1;", code.trim().to_uppercase());
                            }
                        }
                        CountryMode::Off => {}
                    }
                    line!("    }}");
                    if guards.never_block.is_empty() {
                        line!("    map \"${{{var}_hit}}$guaita_acme_path\" ${var}_cut {{");
                        line!("        \"10\" 1;");
                        line!("        default 0;");
                        line!("    }}");
                    } else {
                        line!(
                            "    map \"${{{var}_hit}}$guaita_acme_path:$guaita_never_block\" ${var}_cut {{"
                        );
                        line!("        \"10:0\" 1;");
                        line!("        default 0;");
                        line!("    }}");
                    }
                }
            }
            line!("");
        }

        // nginx's own counters (active connections, totals) for the monitoring page.
        // Not a vhost: the trailing comment keeps it out of the `server {{` count that
        // guards the render (one block per enabled host plus the panel).
        line!("    # nginx counters for the monitoring page");
        line!("    server {{ # stub_status, not a vhost");
        line!("        listen unix:{};", self.status_sock_path().display());
        line!("        location = /status {{");
        line!("            stub_status;");
        line!("            access_log off;");
        line!("        }}");
        line!("    }}");
        line!("");
        // Panel + API: always present, this is the administration path.
        line!("    # panel + API (always)");
        line!("    server {{");
        line!("        listen {} default_server;", self.admin_port);
        line!("        server_name _;");
        // nginx turns its own relative redirects into absolute ones (using `Host` and
        // `$server_port`) unless told otherwise, and behind another proxy `Host` is the
        // upstream's address: `/` would send the browser to http://192.168.x.x:<port>/admin/.
        // A relative `Location` resolves against the address the browser used, whoever
        // rewrote `Host` on the way in.
        line!("        absolute_redirect off;");
        // The panel is not proxy traffic: its requests must not inflate the monitoring
        // series or the top talkers (an auto-refreshing page would chart itself).
        line!("        access_log off;");
        line!("");
        // Which configuration is the running master serving? `nginx -t` only proves the file is
        // valid; the running process can still refuse it (a port already bound, a certificate
        // that will not load). The core reads this after every reload and only then believes the
        // save took. Loopback only: the panel can be exposed, this is not for the internet.
        line!("        location = /_guaita/version {{");
        line!("            allow 127.0.0.1;");
        line!("            allow ::1;");
        line!("            deny all;");
        line!("            access_log off;");
        line!("            add_header Cache-Control \"no-store\";");
        line!("            return 200 \"GUAITA_PENDING_VERSION\";");
        line!("        }}");
        line!("");
        line!("        location /admin/api/ {{");
        line!(
            "            proxy_pass http://127.0.0.1:{}/api/;",
            self.api_port
        );
        line!("            proxy_http_version 1.1;");
        line!("            proxy_set_header Host              $guaita_host;");
        line!("            proxy_set_header X-Real-IP         $remote_addr;");
        line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
        // The outer host's value survives the hop: the core sets `Secure` on the session cookie
        // and derives the passkey RP ID from what it sees here.
        line!("            proxy_set_header X-Forwarded-Proto $guaita_proto;");
        // SSE (live flows): no buffering and no cutting the connection at 60 s.
        line!("            proxy_buffering off;");
        line!("            proxy_read_timeout 1h;");
        line!("        }}");
        line!("");
        match &self.panel_dir {
            // Production: the panel is static and served from disk, with no Node behind it.
            Some(dir) => {
                line!("        location = /admin {{ return 301 /admin/; }}");
                line!("        location /admin/ {{");
                line!("            alias {}/;", dir.display());
                line!("            index index.html;");
                // SPA with browser routes: anything that is not a file falls back to index.
                line!("            try_files $uri $uri/ /admin/index.html;");
                line!("            access_log off;");
                line!("        }}");
            }
            None => {
                line!("        location /admin/ {{");
                line!(
                    "            proxy_pass http://127.0.0.1:{};",
                    self.panel_port
                );
                line!("            proxy_http_version 1.1;");
                line!("            proxy_set_header Host            $host;");
                line!("            proxy_set_header Upgrade         $http_upgrade;");
                line!("            proxy_set_header Connection      $connection_upgrade;");
                line!("            proxy_read_timeout 1h;");
                line!("        }}");
            }
        }
        line!("");
        line!("        location = / {{ return 302 /admin/; }}");
        line!("    }}");
        line!("");

        let mut spans = Vec::new();
        let enabled: Vec<&Host> = hosts.iter().filter(|h| h.enabled).collect();
        // The `default_server` is the host flagged as default; if there is none yet
        // (older config), the first one keeps the previous behavior.
        let default_id = enabled
            .iter()
            .find(|h| h.is_default_host())
            .or_else(|| enabled.first())
            .map(|h| h.id.clone());

        // Every host nginx proxies by itself gets an `upstream` block, single target included:
        // it is the only way to reuse the connection to the app (`keepalive`) instead of
        // opening a TCP connection per request. With inspection on the client is the core and
        // it balances, so there is nothing to declare here.
        for host in enabled.iter().filter(|h| poolable(h)) {
            let targets = host.targets();
            line!(
                "    # upstream for {} — {} targets",
                host.hostname,
                targets.len()
            );
            line!("    upstream {} {{", host.pool_name());
            if targets.len() > 1 {
                match host.balance {
                    crate::hosts::Balance::LeastConn => line!("        least_conn;"),
                    crate::hosts::Balance::IpHash => line!("        ip_hash;"),
                    crate::hosts::Balance::RoundRobin => {}
                }
            }
            for target in &targets {
                let server = upstream_server(&target.url);
                let mut options: Vec<String> = Vec::new();
                if target.weight > 1 {
                    options.push(format!("weight={}", target.weight));
                }
                if target.backup {
                    options.push("backup".to_string());
                }
                if options.is_empty() {
                    line!("        server {server};");
                } else {
                    line!("        server {server} {};", options.join(" "));
                }
            }
            // Idle connections kept per worker: enough for a burst, small enough that the app
            // does not hold hundreds of sockets open. nginx drops them after
            // `keepalive_timeout` anyway.
            line!("        keepalive 32;");
            line!("    }}");
            line!("");
        }

        // Without an explicit TLS default server nginx would hand an unknown SNI the first
        // vhost's certificate. Refusing the handshake reveals no site name and no certificate.
        let any_tls = enabled.iter().any(|host| host.tls);
        let tls_default = enabled
            .iter()
            .any(|host| default_id.as_deref() == Some(host.id.as_str()) && host.tls);
        if any_tls && !tls_default {
            let https_port = self.https_port.load(Ordering::Relaxed);
            line!("    # unknown SNI: refuse the handshake before showing any certificate");
            line!("    server {{");
            line!("        listen {https_port} ssl default_server;");
            line!("        server_name _;");
            line!("        ssl_reject_handshake on;");
            line!("    }}");
            line!("");
        }

        for host in &enabled {
            let mut names = vec![host.hostname.clone()];
            names.extend(host.aliases.iter().cloned());
            let names_line = names.join(" ");
            let is_default_listen = default_id.as_deref() == Some(host.id.as_str());
            let host_access = access.map(|store| store.resolve(host)).unwrap_or_default();
            let only_https = host.https_only();
            // Headers set at `server{}` level are not inherited by a location that defines its
            // own, so the identity from mTLS and forward-auth travels with the host's headers.
            let mut headers = host.headers.clone();
            if host.forward_auth.enabled() {
                for (name, value) in [
                    ("X-Auth-Request-User", "$guaita_auth_user"),
                    ("X-Auth-Request-Email", "$guaita_auth_email"),
                    ("X-Auth-Request-Groups", "$guaita_auth_groups"),
                ] {
                    headers.push(crate::hosts::Header {
                        name: name.to_string(),
                        value: value.to_string(),
                        response: false,
                    });
                }
            }
            if host.client_tls.enabled() && host.client_tls.headers {
                for (name, value) in [
                    ("X-Client-Verify", "$ssl_client_verify"),
                    ("X-Client-DN", "$ssl_client_s_dn"),
                ] {
                    headers.push(crate::hosts::Header {
                        name: name.to_string(),
                        value: value.to_string(),
                        response: false,
                    });
                }
            }
            // With the feature off these headers are not set, so a client could send them and
            // pass itself off as authenticated: they are stripped instead of forwarded.
            for name in [
                "X-Auth-Request-User",
                "X-Auth-Request-Email",
                "X-Auth-Request-Groups",
                "X-Client-Verify",
                "X-Client-DN",
            ] {
                let already_set = headers
                    .iter()
                    .any(|header| header.name.eq_ignore_ascii_case(name));
                if !already_set {
                    headers.push(crate::hosts::Header {
                        name: name.to_string(),
                        value: String::new(),
                        response: false,
                    });
                }
            }
            let hosts_port = self.hosts_port.load(Ordering::Relaxed);
            let https_port = self.https_port.load(Ordering::Relaxed);

            // HTTPS only: the hosts port is left for the ACME challenge and the 301.
            if only_https {
                line!("    # host {} — {} (HTTPS only)", host.id, host.hostname);
                line!("    server {{");
                if is_default_listen {
                    line!("        listen {hosts_port} default_server;");
                } else {
                    line!("        listen {hosts_port};");
                }
                line!("        server_name {names_line};");
                line!("");
                line!("        # the http-01 challenge is validated here, before the redirect");
                line!("        location ^~ /.well-known/acme-challenge/ {{");
                if !host_access.is_empty() {
                    line!("            auth_basic off;");
                    line!("            allow all;");
                }
                line!("            root {};", self.acme_root.display());
                line!("            default_type text/plain;");
                line!("            try_files $uri =404;");
                line!("            access_log off;");
                line!("        }}");
                line!("");
                line!("        location / {{");
                line!("            return 301 https://$host$request_uri;");
                line!("        }}");
                line!("    }}");
                line!("");
            }

            line!("    # host {} — {}", host.id, host.hostname);
            line!("    server {{");
            if host.tls {
                if is_default_listen {
                    line!("        listen {https_port} ssl default_server;");
                } else {
                    line!("        listen {https_port} ssl;");
                }
                // A host forced to HTTPS no longer listens in clear: the block above redirects.
                if !only_https {
                    if is_default_listen {
                        line!("        listen {hosts_port} default_server;");
                    } else {
                        line!("        listen {hosts_port};");
                    }
                }
            } else if is_default_listen {
                line!("        listen {hosts_port} default_server;");
            } else {
                line!("        listen {hosts_port};");
            }
            line!("        server_name {names_line};");
            // HTTP/2 is negotiated with ALPN, so it only applies to a TLS listener; gRPC needs
            // it even without TLS (h2c with prior knowledge).
            if (host.tls && host.http2) || host.grpc {
                line!("        http2 on;");
            }
            if host.gzip {
                line!("        gzip on;");
                line!("        gzip_vary on;");
                line!("        gzip_proxied any;");
                line!("        gzip_comp_level 5;");
                line!("        gzip_min_length 256;");
                line!(
                    "        gzip_types text/plain text/css text/xml application/json application/javascript application/xml image/svg+xml;"
                );
            }
            let body_default = if snippet_sets_body_limit(&host.snippet) {
                0
            } else {
                DEFAULT_MAX_BODY_KIB
            };
            for extra in body_limit_lines(&host.upstream_options, body_default, "        ") {
                line!("{extra}");
            }
            for extra in response_header_lines(&host.headers, "        ") {
                line!("{extra}");
            }
            if host.security_headers {
                // Everything the app may already send is hidden first, so the header below is
                // the one the visitor gets, not a second copy.
                for name in [
                    "Server",
                    "X-Powered-By",
                    "X-AspNet-Version",
                    "X-AspNetMvc-Version",
                ] {
                    line!("        proxy_hide_header {name};");
                }
                for (name, value) in SECURITY_HEADERS {
                    let custom = host
                        .headers
                        .iter()
                        .any(|header| header.response && header.name.eq_ignore_ascii_case(name));
                    if !custom {
                        line!("        add_header {name} \"{value}\" always;");
                    }
                }
            }
            if host.tls {
                let cert = self.certs_dir.join(&host.id).join("fullchain.pem");
                let key = self.certs_dir.join(&host.id).join("privkey.pem");
                line!("        ssl_certificate     {};", cert.display());
                line!("        ssl_certificate_key {};", key.display());
                // No session tickets: with them, a forged or replayed ticket resumes the
                // session without re-validating the client certificate (nginx advisories
                // CVE-2025-23419 and CVE-2026-97629). The shared id cache still resumes
                // without them.
                line!("        ssl_session_tickets off;");
                if host.client_tls.enabled() {
                    line!(
                        "        ssl_client_certificate {};",
                        self.client_ca_path(&host.id).display()
                    );
                    line!(
                        "        ssl_verify_client {};",
                        if host.client_tls.mode == crate::hosts::ClientTlsMode::Required {
                            "on"
                        } else {
                            "optional"
                        }
                    );
                    line!("        ssl_verify_depth 3;");
                }
                if host.hsts {
                    let value = if host.hsts_subdomains {
                        "max-age=31536000; includeSubDomains"
                    } else {
                        "max-age=31536000"
                    };
                    line!("        add_header Strict-Transport-Security \"{value}\" always;");
                }
                if host.ocsp {
                    line!("        ssl_stapling on;");
                    line!("        ssl_stapling_verify on;");
                    line!("        ssl_trusted_certificate {};", cert.display());
                }
            }

            // A challenge needs a proxy to hand the request to: a host that answers with
            // `return` has nothing to pass on, and a gRPC service has no browser to solve it.
            let challenge = host.response == crate::hosts::ResponseMode::Proxy && !host.grpc;
            if host.serves_panel(self.admin_port) {
                // The operator's way back in — from the local networks only.
                line!("        if ($guaita_panel_blocked) {{ return 403; }}");
                if challenge {
                    line!("        if ($guaita_panel_challenged) {{ return 418; }}");
                    line!("        if ($guaita_panel_challenged_vid) {{ return 418; }}");
                }
            } else {
                let (blocked_var, challenged_var, vid_var) = if guards.never_block.is_empty() {
                    (
                        "guaita_blocked",
                        "guaita_challenged",
                        "guaita_challenged_vid",
                    )
                } else {
                    (
                        "guaita_blocked_eff",
                        "guaita_challenged_eff",
                        "guaita_challenged_vid_eff",
                    )
                };
                line!("        if (${blocked_var}) {{ return 403; }}");
                if challenge {
                    line!("        if (${challenged_var}) {{ return 418; }}");
                    line!("        if (${vid_var}) {{ return 418; }}");
                }
                // Outside the country policies: a wall, or the same challenge a visitor gets — a
                // challenge needs a proxy to hand the request to, so `return` and gRPC get 403.
                // One `if` per policy, in the order they were written: the first cut wins.
                if let Some((_, policies)) =
                    country_hosts.iter().find(|(other, _)| other.id == host.id)
                {
                    for (policy, var) in policies {
                        let status = match policy.action {
                            CountryAction::Challenge if challenge => 418,
                            CountryAction::Drop => 444,
                            _ => 403,
                        };
                        line!("        if (${var}_cut) {{ return {status}; }}");
                    }
                }
            }
            if challenge {
                // 418 is "I refuse to brew coffee": it says nothing to a client, and the
                // `error_page` turns it into the one request the core needs to ask for the proof
                // of work. The named location proxies to the core, which either lets a pass
                // cookie through (it is the proxy anyway) or answers the challenge page.
                line!("        error_page 418 = @guaita_challenge;");
                line!("        location @guaita_challenge {{");
                line!("            proxy_pass http://unix:{socket};");
                line!("            proxy_http_version 1.1;");
                line!(
                    "            proxy_set_header X-Host-Id         {};",
                    host.id
                );
                line!("            proxy_set_header X-Guaita-Challenge 1;");
                line!("            proxy_set_header X-Real-IP         $remote_addr;");
                line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_set_header Upgrade           $http_upgrade;");
                line!("            proxy_set_header Connection        $connection_upgrade;");
                line!("            proxy_buffering off;");
                line!("        }}");
            }
            // `burst` is the bucket nginx needs to reject instead of delaying, and it does not
            // accept 0: without an extra allowance the floor is 1. `limit_req_status` is only
            // allowed once per location, so both zones share it, together with the dry run: the
            // switch is "measure, do not cut", and it means the same for every zone here.
            let rate_zones = host.limits.rps > 0 || host.limits.profile_rps > 0;
            let conn_zones = host.limits.connections > 0 || host.limits.profile_connections > 0;
            if host.limits.rps > 0 {
                line!(
                    "        limit_req zone=guaita_rl_{} burst={} nodelay;",
                    host.id,
                    host.limits.burst.max(1)
                );
            }
            if host.limits.profile_rps > 0 {
                line!(
                    "        limit_req zone=guaita_prl_{} burst={} nodelay;",
                    host.id,
                    host.limits.profile_burst.max(1)
                );
            }
            if rate_zones {
                line!("        limit_req_status 429;");
                if host.limits.dry_run {
                    line!("        limit_req_dry_run on;");
                }
            }
            if host.limits.connections > 0 {
                line!(
                    "        limit_conn guaita_cl_{} {};",
                    host.id,
                    host.limits.connections
                );
            }
            if host.limits.profile_connections > 0 {
                line!(
                    "        limit_conn guaita_pcl_{} {};",
                    host.id,
                    host.limits.profile_connections
                );
            }
            if conn_zones {
                line!("        limit_conn_status 429;");
            }
            if host.forward_auth.enabled() {
                line!("        auth_request /_guaita_forward_auth;");
                line!(
                    "        auth_request_set $guaita_auth_user $upstream_http_x_auth_request_user;"
                );
                line!(
                    "        auth_request_set $guaita_auth_email $upstream_http_x_auth_request_email;"
                );
                line!(
                    "        auth_request_set $guaita_auth_groups $upstream_http_x_auth_request_groups;"
                );
                if !host.forward_auth.login_url.trim().is_empty() {
                    line!("        error_page 401 = @guaita_forward_auth_login;");
                }
            }
            // `satisfy any`: an allowed IP gets through without a password; the rest need one.
            if !host_access.allow.is_empty() && host_access.needs_auth() {
                line!("        satisfy any;");
            }
            // IP rules from the access lists: allows first, then everything else out.
            if host_access.has_ip_rules() {
                for net in &host_access.allow {
                    line!("        allow {net};");
                }
                for net in &host_access.deny {
                    line!("        deny {net};");
                }
                if !host_access.allow.is_empty() {
                    line!("        deny all;");
                }
            }
            if host_access.needs_auth() {
                line!("        auth_basic \"guaita\";");
                line!(
                    "        auth_basic_user_file {};",
                    self.access_dir()
                        .join(format!("{}.htpasswd", host.id))
                        .display()
                );
            }
            line!("");

            if !host.snippet.trim().is_empty() {
                let marker = format!("        # snippet:begin {}", host.id);
                line!("{marker}");
                let start = lines.len() + 1;
                for snippet_line in host.snippet.lines() {
                    lines.push(snippet_line.to_string());
                }
                let end = lines.len();
                line!("        # snippet:end {}", host.id);
                spans.push(Span {
                    start,
                    end,
                    host_id: host.id.clone(),
                    hostname: host.hostname.clone(),
                });
            }

            line!("");
            line!("        # ACME challenge (http-01): served from disk, never from the upstream");
            line!("        location ^~ /.well-known/acme-challenge/ {{");
            if host.forward_auth.enabled() {
                // Let's Encrypt cannot authenticate: the challenge skips the subrequest.
                line!("            auth_request off;");
            }
            if !host_access.is_empty() {
                // Let's Encrypt cannot authenticate: the challenge is left out of auth and IPs.
                line!("            auth_basic off;");
                line!("            allow all;");
            }
            line!("            root {};", self.acme_root.display());
            line!("            default_type text/plain;");
            line!("            try_files $uri =404;");
            line!("            access_log off;");
            line!("        }}");
            line!("");
            if host.forward_auth.enabled() {
                let timeout = if host.forward_auth.timeout_ms > 0 {
                    format!("{}ms", host.forward_auth.timeout_ms)
                } else {
                    "2s".to_string()
                };
                line!("        # delegated authentication (auth_request): oauth2-proxy, Authelia…");
                line!("        location = /_guaita_forward_auth {{");
                line!("            internal;");
                line!("            auth_request off;");
                line!("            proxy_pass {};", host.forward_auth.url.trim());
                line!("            proxy_pass_request_body off;");
                line!("            proxy_set_header Content-Length \"\";");
                line!(
                    "            proxy_set_header X-Original-URL $scheme://$http_host$request_uri;"
                );
                line!("            proxy_set_header X-Original-Method $request_method;");
                line!("            proxy_set_header X-Real-IP $remote_addr;");
                line!("            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_connect_timeout {timeout};");
                line!("            proxy_read_timeout {timeout};");
                line!("        }}");
                let login = host.forward_auth.login_url.trim();
                if !login.is_empty() {
                    let separator = if login.contains('?') { '&' } else { '?' };
                    line!("");
                    line!("        location @guaita_forward_auth_login {{");
                    line!(
                        "            return 302 {login}{separator}rd=$scheme://$http_host$request_uri;"
                    );
                    line!("        }}");
                }
                line!("");
            }
            // Custom locations: they go before `location /` and do not pass through the core.
            for location in &host.locations {
                let path = location.path.trim();
                if path.starts_with("= ") {
                    line!("        location {path} {{");
                } else {
                    line!("        location ^~ {path} {{");
                }
                match location.access {
                    LocationAccess::Deny => {
                        line!("            return 403;");
                        line!("        }}");
                        line!("");
                        continue;
                    }
                    LocationAccess::LanOnly => {
                        for network in LOCAL_NETWORKS {
                            line!("            allow {network};");
                        }
                        line!("            deny all;");
                        line!("        }}");
                        line!("");
                        continue;
                    }
                    LocationAccess::Proxy => {}
                }
                let target = location.upstream.trim();
                let pass = if target.starts_with("unix:") {
                    format!("http://{target}:/")
                } else if location.strip_prefix {
                    format!("{}/", target.trim_end_matches('/'))
                } else {
                    target.to_string()
                };
                line!("            proxy_pass {pass};");
                line!("            proxy_http_version 1.1;");
                line!("            proxy_set_header Host              $http_host;");
                line!("            proxy_set_header X-Real-IP         $remote_addr;");
                line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_set_header Upgrade           $http_upgrade;");
                line!("            proxy_set_header Connection        $connection_upgrade;");
                line!("            proxy_buffering off;");
                for extra in body_limit_lines(&location.options, 0, "            ") {
                    line!("{extra}");
                }
                for extra in upstream_option_lines(&location.options, target, "            ") {
                    line!("{extra}");
                }
                for extra in request_header_lines(&headers, "proxy_set_header", "            ") {
                    line!("{extra}");
                }
                line!("        }}");
                line!("");
            }
            line!("        location / {{");

            match host.response {
                ResponseMode::Proxy => {
                    if host.grpc {
                        if host.inspect {
                            line!("            grpc_pass unix:{socket};");
                            line!("            grpc_set_header Host              $host;");
                            line!("            grpc_set_header X-Host-Id         {};", host.id);
                            line!("            grpc_set_header X-Real-IP         $remote_addr;");
                            line!(
                                "            grpc_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;"
                            );
                            line!("            grpc_set_header X-Forwarded-Proto $scheme;");
                        } else if host.balanced() {
                            line!("            grpc_pass grpc://{};", host.pool_name());
                        } else {
                            // grpc_pass does not accept the http:// scheme; other targets are valid as is.
                            let target = host
                                .upstream
                                .strip_prefix("http://")
                                .map(|rest| format!("grpc://{rest}"))
                                .unwrap_or_else(|| host.upstream.clone());
                            line!("            grpc_pass {target};");
                        }
                        let read = if host.upstream_options.read_timeout_ms > 0 {
                            format!("{}ms", host.upstream_options.read_timeout_ms)
                        } else {
                            "3600s".to_string()
                        };
                        let send = if host.upstream_options.send_timeout_ms > 0 {
                            format!("{}ms", host.upstream_options.send_timeout_ms)
                        } else {
                            "3600s".to_string()
                        };
                        line!("            grpc_read_timeout {read};");
                        line!("            grpc_send_timeout {send};");
                        for extra in
                            request_header_lines(&headers, "grpc_set_header", "            ")
                        {
                            line!("{extra}");
                        }
                    } else if host.inspect {
                        line!("            proxy_pass http://unix:{socket}:/;");
                        line!("            proxy_http_version 1.1;");
                        let target = host
                            .targets()
                            .first()
                            .map(|target| target.url.clone())
                            .unwrap_or_else(|| host.upstream.clone());
                        for extra in origin_lines(
                            host,
                            &target,
                            origin_vars.get(host.id.as_str()).map(String::as_str),
                            "            ",
                        ) {
                            line!("{extra}");
                        }
                        line!(
                            "            proxy_set_header X-Host-Id         {};",
                            host.id
                        );
                        line!("            proxy_set_header X-Real-IP         $remote_addr;");
                        line!(
                            "            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;"
                        );
                        for extra in forwarded_host_lines(host, &target, "            ") {
                            line!("{extra}");
                        }
                        line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                        line!("            proxy_set_header Upgrade           $http_upgrade;");
                        line!(
                            "            proxy_set_header Connection        $connection_upgrade;"
                        );
                        line!("            proxy_buffering off;");
                        for extra in
                            request_header_lines(&headers, "proxy_set_header", "            ")
                        {
                            line!("{extra}");
                        }
                    } else {
                        let pass = if poolable(host) {
                            format!("http://{}", host.pool_name())
                        } else {
                            host.upstream.clone()
                        };
                        line!("            proxy_pass {pass};");
                        line!("            proxy_http_version 1.1;");
                        let target = host
                            .targets()
                            .first()
                            .map(|target| target.url.clone())
                            .unwrap_or_else(|| host.upstream.clone());
                        for extra in origin_lines(
                            host,
                            &target,
                            origin_vars.get(host.id.as_str()).map(String::as_str),
                            "            ",
                        ) {
                            line!("{extra}");
                        }
                        line!("            proxy_set_header X-Real-IP         $remote_addr;");
                        line!(
                            "            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;"
                        );
                        for extra in forwarded_host_lines(host, &target, "            ") {
                            line!("{extra}");
                        }
                        line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                        line!("            proxy_set_header Upgrade           $http_upgrade;");
                        line!(
                            "            proxy_set_header Connection        $connection_upgrade;"
                        );
                        for extra in
                            upstream_option_lines(&host.upstream_options, &target, "            ")
                        {
                            line!("{extra}");
                        }
                        if host.upstream_options.retry_next && host.balanced() {
                            line!(
                                "            proxy_next_upstream error timeout http_502 http_503 http_504;"
                            );
                        }
                        for extra in
                            request_header_lines(&headers, "proxy_set_header", "            ")
                        {
                            line!("{extra}");
                        }
                    }
                }
                ResponseMode::NotFound => line!("            return 404;"),
                ResponseMode::NoResponse => line!("            return 444;"),
                ResponseMode::Redirect => {
                    line!(
                        "            return {} '{}';",
                        host.redirect_code,
                        escape_nginx(&host.redirect_to, false)
                    );
                }
                ResponseMode::Html => {
                    line!("            default_type text/html;");
                    let html_lines: Vec<&str> = host.html.lines().collect();
                    if let Some((first, rest)) = html_lines.split_first() {
                        // One physical line per element so the snippet error mapping
                        // keeps pointing at the right line.
                        if rest.is_empty() {
                            line!("            return 200 '{}';", escape_nginx(first, true));
                        } else {
                            line!("            return 200 '{}", escape_nginx(first, true));
                            for (index, extra) in rest.iter().enumerate() {
                                if index + 1 == rest.len() {
                                    line!("{}';", escape_nginx(extra, true));
                                } else {
                                    line!("{}", escape_nginx(extra, true));
                                }
                            }
                        }
                    } else {
                        line!("            return 200 '';");
                    }
                }
            }

            line!("        }}");
            line!("    }}");
            line!("");
        }

        line!("}}");
        line!("");

        // ── layer 4: TCP/UDP. Shares `nginx -t` and the reload with the vhosts.
        let live: Vec<&crate::streams::StreamProxy> =
            streams.iter().filter(|item| item.enabled).collect();
        if !live.is_empty() {
            line!("# layer 4 proxies (TCP/UDP): they do not pass through the core");
            line!("stream {{");
            // http's `combined` does not exist here: the stream log needs its own format.
            if logging.stream {
                line!(
                    "    log_format guaita_stream '$remote_addr [$time_local] $protocol $status $bytes_sent/$bytes_received $session_time';"
                );
                line!(
                    "    access_log {} guaita_stream;",
                    self.log_dir().join("stream-access.log").display()
                );
            } else {
                line!("    access_log off;");
            }
            // Layer 4 has no HTTP phase and nginx stream has no `if`: a banned address is
            // routed to a local dead end that answers nothing and closes the connection.
            let sink_socket = self
                .conf_path
                .parent()
                .map(|dir| dir.join("stream-sink.sock"))
                .unwrap_or_else(|| PathBuf::from("/data/nginx/stream-sink.sock"));
            line!("    # dead end for blocked layer 4 connections: no data, then close");
            line!("    server {{");
            line!("        listen unix:{};", sink_socket.display());
            line!("        return \"\";");
            line!("    }}");
            line!("    # bans and never-block addresses, same maps as the vhosts");
            line!("    geo $guaita_stream_blocked {{");
            line!("        default 0;");
            line!("        include {};", self.bans_map_path().display());
            line!("    }}");
            if !guards.never_block.is_empty() {
                line!("    geo $guaita_stream_never {{");
                line!("        default 0;");
                for entry in &guards.never_block {
                    line!("        {entry} 1;");
                }
                line!("    }}");
            }
            let any_limit = live.iter().any(|item| item.limit_conn > 0);
            if any_limit {
                line!("    # IPv6 clients count by /64 in layer 4 too");
                line!("    map $remote_addr $guaita_stream_client_key {{");
                line!("        \"~^::ffff:([0-9.]+)$\" $1;");
                line!("        \"~^((?:[0-9a-fA-F]{{1,4}}:){{3}}[0-9a-fA-F]{{1,4}}):\" $1;");
                line!(
                    "        \"~^([0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}})::\" $1:0;"
                );
                line!("        \"~^([0-9a-fA-F]{{1,4}}:[0-9a-fA-F]{{1,4}})::\" $1:0:0;");
                line!("        \"~^([0-9a-fA-F]{{1,4}})::\" $1:0:0:0;");
                line!("        \"~^::\" 0:0:0:0;");
                line!("        default $remote_addr;");
                line!("    }}");
                for (index, item) in live.iter().enumerate() {
                    if item.limit_conn > 0 {
                        line!(
                            "    limit_conn_zone $guaita_stream_client_key zone=guaita_stream_{index}:10m;"
                        );
                    }
                }
            }
            let any_country = live
                .iter()
                .any(|item| item.countries.iter().any(|policy| policy.active()));
            if any_country {
                line!("    # client country for layer 4");
                line!("    geo $guaita_stream_country {{");
                line!("        default \"\";");
                line!("        include {};", self.countries_map_path().display());
                line!("    }}");
            }
            for (index, item) in live.iter().enumerate() {
                let mut key_parts: Vec<String> = vec!["$guaita_stream_blocked".to_string()];
                for (slot, policy) in item
                    .countries
                    .iter()
                    .filter(|policy| policy.active())
                    .enumerate()
                {
                    let var = format!("guaita_sc_{index}_{slot}");
                    line!("    map $guaita_stream_country {var}_hit {{");
                    match policy.mode {
                        crate::hosts::CountryMode::Allow => {
                            line!("        default 1;");
                            for code in &policy.list {
                                line!("        {} 0;", code.trim().to_uppercase());
                            }
                        }
                        crate::hosts::CountryMode::Block => {
                            line!("        default 0;");
                            for code in &policy.list {
                                line!("        {} 1;", code.trim().to_uppercase());
                            }
                        }
                        crate::hosts::CountryMode::Off => {}
                    }
                    line!("    }}");
                    key_parts.push(format!("${var}_hit"));
                }
                if !guards.never_block.is_empty() {
                    key_parts.push("$guaita_stream_never".to_string());
                }
                let default_target = if item.targets.len() > 1 {
                    format!("guaita_stream_{}", item.id)
                } else {
                    item.targets.first().cloned().unwrap_or_default()
                };
                line!(
                    "    map \"{}\" $guaita_stream_{index}_target {{",
                    key_parts.join(":")
                );
                if !guards.never_block.is_empty() {
                    line!("        \"~^[01:]+:1$\" {default_target};");
                }
                line!("        \"~1\" unix:{};", sink_socket.display());
                line!("        default {default_target};");
                line!("    }}");
                if item.targets.len() > 1 {
                    line!("    upstream guaita_stream_{} {{", item.id);
                    if item.balance == crate::streams::StreamBalance::LeastConn {
                        line!("        least_conn;");
                    }
                    for target in &item.targets {
                        line!("        server {target};");
                    }
                    line!("    }}");
                }
                line!("    server {{");
                if item.protocol == crate::streams::StreamProtocol::Udp {
                    line!("        listen {} udp;", item.listen_port);
                } else {
                    line!("        listen {};", item.listen_port);
                }
                for network in &item.allow {
                    line!("        allow {network};");
                }
                for network in &item.deny {
                    line!("        deny {network};");
                }
                if !item.allow.is_empty() && !item.deny.contains(&"all".to_string()) {
                    line!("        deny all;");
                }
                if item.limit_conn > 0 {
                    line!(
                        "        limit_conn guaita_stream_{index} {};",
                        item.limit_conn
                    );
                }
                line!("        proxy_pass $guaita_stream_{index}_target;");
                if item.proxy_protocol {
                    line!("        proxy_protocol on;");
                }
                line!("        proxy_connect_timeout 5s;");
                line!("        proxy_timeout 1h;");
                line!("    }}");
                line!("");
            }
            line!("}}");
            line!("");
        }

        (lines.join("\n"), spans)
    }

    /// Validates and applies. Returns the new state or the `nginx -t` error (already mapped to the snippet).
    pub fn apply(&self, hosts: &[Host]) -> Result<State, String> {
        self.apply_with(hosts, None, &[], &LogPrefs::default(), &Default::default())
    }

    /// Same as [`Self::apply`], resolving the host access lists. The `htpasswd` files must
    /// already be written: the caller syncs them first (see `App::apply`).
    pub fn apply_with(
        &self,
        hosts: &[Host],
        access: Option<&crate::access::AccessStore>,
        streams: &[crate::streams::StreamProxy],
        logging: &LogPrefs,
        tunnel: &crate::tunnel::TunnelPrefs,
    ) -> Result<State, String> {
        self.ensure_bans_map();
        // mTLS: the bundles must exist before `nginx -t` reads them.
        self.sync_client_cas(hosts)?;
        let (rendered, spans) = self.render_with(hosts, access, streams, logging, tunnel);
        // Each enabled host may generate two blocks (HTTP that redirects + HTTPS), plus the
        // default TLS server that refuses unknown SNI names.
        let enabled: Vec<&Host> = hosts.iter().filter(|host| host.enabled).collect();
        let default_id = enabled
            .iter()
            .find(|host| host.is_default_host())
            .or_else(|| enabled.first())
            .map(|host| host.id.clone());
        let tls_reject = enabled.iter().any(|host| host.tls)
            && !enabled
                .iter()
                .any(|host| default_id.as_deref() == Some(host.id.as_str()) && host.tls);
        let expected = 1
            + usize::from(tls_reject)
            + hosts
                .iter()
                .filter(|host| host.enabled)
                .map(|host| 1 + usize::from(host.https_only()))
                .sum::<usize>();
        // Only the blocks the render generates in `http{}`, not a `server {` from custom HTML
        // nor those in `stream{}` (those use another indent and another count).
        let http_part = rendered.split("\nstream {").next().unwrap_or(&rendered);
        let blocks = http_part
            .lines()
            .filter(|line| *line == "    server {")
            .count();
        if blocks != expected {
            let msg =
                format!("unexpected server{{}} count: {blocks} for {expected} expected blocks");
            self.set_error(&msg, None);
            return Err(msg);
        }

        if let Some(dir) = self.conf_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            for sub in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
                std::fs::create_dir_all(dir.join("tmp").join(sub)).ok();
            }
            std::fs::create_dir_all(self.log_dir()).ok();
            for name in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
                std::fs::create_dir_all(self.tmp_dir().join(name)).ok();
            }
        }

        let tmp = self.conf_path.with_extension("conf.tmp");
        // The marker goes in the rendered file and travels back through the running master: this
        // is the only proof that the process accepted what `-t` approved.
        let token = crate::profile::new_id();
        let rendered = rendered.replace(VERSION_MARKER, &token);
        std::fs::write(&tmp, &rendered).map_err(|e| e.to_string())?;

        if let Err(stderr) = run_nginx_t(&tmp) {
            std::fs::remove_file(&tmp).ok();
            let (message, host) = map_error(&stderr, &spans);
            self.set_error(
                &message,
                host.as_ref().map(|(id, _)| (id.clone(), message.clone())),
            );
            return Err(message);
        }

        std::fs::rename(&tmp, &self.conf_path).map_err(|e| {
            self.set_error(&e.to_string(), None);
            e.to_string()
        })?;

        let reload = self.reload_running();
        {
            let mut state = self.state.lock().unwrap();
            state.generation += 1;
            state.last_error = reload.as_ref().err().cloned();
            state.server_blocks = blocks;
            state.last_applied_ms = Some(now_ms());
            state.conf_path = self.conf_path.display().to_string();
            state.banned_ips = self.bans_map_count();
            state.host_errors.clear();
            state.served_version = None;
            match &reload {
                // A signal was sent: only the running master can tell whether it took.
                Ok(true) => {
                    state.expected_version = Some(token);
                    state.reload_error = None;
                }
                // Nothing to signal (nginx is not up yet): no verdict to wait for.
                Ok(false) => {
                    state.expected_version = None;
                    state.reload_error = None;
                }
                Err(error) => {
                    state.expected_version = None;
                    state.reload_error = Some(error.clone());
                }
            }
        }
        // `status()` fills in version and running, which do not live in the stored state.
        Ok(self.status())
    }

    /// Writes the bans map and reloads, with the same pipeline as the config: `.tmp` ->
    /// `nginx -t` on the live config -> `rename` -> reload. With no changes it touches nothing.
    pub fn apply_bans(
        &self,
        ips: &[String],
        challenges: &[String],
        challenged_vids: &[String],
    ) -> Result<Option<State>, String> {
        self.ensure_bans_map();
        let files = [
            (self.bans_map_path(), bans_map_text(ips)),
            (self.challenge_map_path(), challenge_map_text(challenges)),
            (
                self.challenges_vid_map_path(),
                challenged_vid_map_text(challenged_vids),
            ),
        ];
        // What changed and what did not: the lists are rewritten together or not at all, so one
        // `nginx -t` covers them all and the reload is a single one.
        let mut changed: Vec<(std::path::PathBuf, String)> = Vec::new();
        for (path, content) in files {
            if std::fs::read_to_string(&path).unwrap_or_default() != content {
                changed.push((path, content));
            }
        }
        if changed.is_empty() {
            self.state.lock().unwrap().banned_ips = ips.len();
            return Ok(None);
        }
        let mut written: Vec<(std::path::PathBuf, std::path::PathBuf)> = Vec::new();
        for (path, content) in &changed {
            let tmp = path.with_extension("map.tmp");
            if let Err(err) = std::fs::write(&tmp, content) {
                for (_, tmp) in &written {
                    std::fs::remove_file(tmp).ok();
                }
                std::fs::remove_file(&tmp).ok();
                return Err(err.to_string());
            }
            written.push((path.clone(), tmp));
        }
        if let Err(stderr) = run_nginx_t(&self.conf_path) {
            for (_, tmp) in &written {
                std::fs::remove_file(tmp).ok();
            }
            let message = summarize_stderr(&stderr);
            self.set_error(&message, None);
            return Err(message);
        }
        for (path, tmp) in &written {
            std::fs::rename(tmp, path).map_err(|err| err.to_string())?;
        }
        let reload = self.reload_running();
        {
            let mut state = self.state.lock().unwrap();
            state.generation += 1;
            state.last_applied_ms = Some(now_ms());
            state.banned_ips = ips.len();
            if let Err(err) = &reload {
                state.last_error = Some(err.clone());
            }
        }
        reload.map_err(|err| err.to_string())?;
        Ok(Some(self.status()))
    }

    /// Full configuration rendered for the given hosts, without validating or installing.
    pub fn render_config(&self, hosts: &[Host]) -> String {
        self.render(hosts).0
    }

    /// Runs `nginx -t` on each vhost **separately** with the given binary, without touching the
    /// active config. Returns only the ones that fail.
    pub fn preflight(&self, hosts: &[Host], binary: &str) -> Vec<PreflightFailure> {
        let dir = self
            .conf_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        std::fs::create_dir_all(&dir).ok();
        self.sync_client_cas(hosts).ok();
        let mut failures = Vec::new();
        for host in hosts.iter().filter(|host| host.enabled) {
            let (rendered, _) = self.render(std::slice::from_ref(host));
            let file = dir.join(format!(".preflight-{}.conf", host.id));
            if std::fs::write(&file, rendered).is_err() {
                failures.push(PreflightFailure {
                    host_id: host.id.clone(),
                    hostname: host.hostname.clone(),
                    error: "could not write the test file".to_string(),
                });
                continue;
            }
            let result = run_binary_t(binary, &file);
            std::fs::remove_file(&file).ok();
            if let Err(stderr) = result {
                failures.push(PreflightFailure {
                    host_id: host.id.clone(),
                    hostname: host.hostname.clone(),
                    error: summarize_stderr(&stderr),
                });
            }
        }
        failures
    }

    /// Signals the running master, if there is one. `Ok(false)` means there was nothing to
    /// signal (no pid file, or a stale one that no longer belongs to nginx).
    fn reload_running(&self) -> Result<bool, String> {
        let pid = std::fs::read_to_string(self.pid_path()).unwrap_or_default();
        let pid = pid.trim().to_string();
        if pid.is_empty() {
            return Ok(false);
        }
        // A hard kill (SIGKILL from a container manager) leaves the pid file behind, and inside a
        // fresh container that number already belongs to somebody else: the entrypoint is PID 1
        // and the core is right behind it. `nginx -s reload` would HUP that process, which is how
        // restarting the container ended up killing the core itself. Signal nothing we cannot
        // identify as nginx.
        if !is_nginx(&pid) {
            tracing::warn!(pid = %pid, "stale nginx pid file, nothing to reload");
            let _ = std::fs::remove_file(self.pid_path());
            return Ok(false);
        }
        run_nginx(&["-s", "reload", "-c"], &self.conf_path).map(|_| true)
    }

    /// Waits for the running master to serve the generation that was just written down.
    ///
    /// `nginx -t` proves the file is valid; only the running process can refuse it — a port that
    /// is already bound, a certificate that will not load at run time. Without this check the
    /// panel said "saved" while the old configuration kept serving.
    pub async fn confirm_reload(&self) {
        let (token, port) = {
            let state = self.state.lock().unwrap();
            (state.expected_version.clone(), self.admin_port)
        };
        let Some(token) = token else { return };
        let deadline = std::time::Instant::now() + CONFIRM_RELOAD_TIMEOUT;
        loop {
            if running_version(port).await.as_deref() == Some(token.as_str()) {
                let mut state = self.state.lock().unwrap();
                // A newer apply may have taken over while this one was polling.
                if state.expected_version.as_deref() == Some(token.as_str()) {
                    state.served_version = Some(token);
                    state.reload_error = None;
                }
                return;
            }
            if std::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        let mut state = self.state.lock().unwrap();
        if state.expected_version.as_deref() != Some(token.as_str()) {
            return;
        }
        let message = "nginx did not take the new configuration; the previous one is still being \
                       served"
            .to_string();
        state.reload_error = Some(message.clone());
        state.last_error = Some(message.clone());
        drop(state);
        tracing::warn!("{message}");
    }

    fn set_error(&self, message: &str, host: Option<(String, String)>) {
        let mut state = self.state.lock().unwrap();
        state.last_error = Some(message.trim().to_string());
        if let Some((id, detail)) = host {
            state.host_errors.insert(id, detail.trim().to_string());
        }
    }
}

/// True only when `pid` is a live nginx: the name is read from the kernel, not from the file.
/// Protective response headers added when a host turns the option on.
const SECURITY_HEADERS: [(&str, &str); 5] = [
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Permissions-Policy", "browsing-topics=()"),
    ("Cross-Origin-Opener-Policy", "same-origin-allow-popups"),
];

/// Networks that count as local for a private path (same list as the core allowlist).
const LOCAL_NETWORKS: [&str; 7] = [
    "127.0.0.0/8",
    "::1/128",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "fe80::/10",
    "fc00::/7",
];

fn is_nginx(pid: &str) -> bool {
    if pid.is_empty() || !pid.chars().all(|c| c.is_ascii_digit()) {
        return false;
    }
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|comm| comm.trim() == "nginx")
        .unwrap_or(false)
}

/// Safe literal inside a single-quoted nginx string. nginx does not allow
/// escaping `$` with a backslash, so in HTML it is encoded as an entity and in URLs as `%24`.
fn escape_nginx(value: &str, html: bool) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '$' => out.push_str(if html { "&#36;" } else { "%24" }),
            c => out.push(c),
        }
    }
    out
}

/// `geo` map contents. One IP per line and always validated: an entry with spaces or
/// newlines would break nginx syntax (and would be configuration injection).
fn bans_map_text(ips: &[String]) -> String {
    let mut list: Vec<&str> = ips
        .iter()
        .map(|ip| ip.trim())
        .filter(|ip| crate::rules::canonical_ban_target(ip).is_ok())
        .collect();
    list.sort_unstable();
    list.dedup();
    let mut out = String::from("# generated by guaita — blocked IPs (batched reload)\n");
    for ip in list {
        out.push_str(ip);
        out.push_str(" 1;\n");
    }
    out
}

/// `geo` contents for the addresses on a challenge. Same validation as the bans map: an entry
/// with spaces or newlines would be configuration injection.
fn challenge_map_text(ips: &[String]) -> String {
    let mut list: Vec<&str> = ips
        .iter()
        .map(|ip| ip.trim())
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .collect();
    list.sort_unstable();
    list.dedup();
    let mut out = String::from("# generated by guaita — addresses on a challenge\n");
    for ip in list {
        out.push_str(ip);
        out.push_str(" 1;\n");
    }
    out
}

/// `map` contents for the visitor ids serving a challenge. Only the id is written: the map is
/// not a place to store signatures or bindings, and nginx extracts the id from the cookie with a
/// `map` regex while the core checks the rest.
fn challenged_vid_map_text(ids: &[String]) -> String {
    let mut list: Vec<&str> = ids
        .iter()
        .map(|id| id.trim())
        .filter(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    list.sort_unstable();
    list.dedup();
    let mut out = String::from("# generated by guaita — visitor ids on a challenge\n");
    for id in list {
        out.push_str(id);
        out.push_str(" 1;\n");
    }
    out
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Translates `nginx -t` output into a useful message: if the error line falls inside a
/// host's snippet, that snippet line and the host are quoted, not the generated file.
fn map_error(stderr: &str, spans: &[Span]) -> (String, Option<(String, String)>) {
    let mut messages: Vec<String> = Vec::new();
    let mut culprit: Option<(String, String)> = None;

    for raw in stderr.lines() {
        let text = raw.trim();
        if text.is_empty()
            || text.starts_with("nginx: configuration file")
            || text.ends_with("is successful")
        {
            continue;
        }
        if let Some(number) = line_number(text)
            && let Some(span) = spans.iter().find(|s| number >= s.start && number <= s.end)
        {
            let snippet_line = number - span.start + 1;
            let message = format!(
                "snippet of {} (line {snippet_line}): {}",
                span.hostname,
                clean_stderr(text)
            );
            culprit = Some((span.host_id.clone(), message.clone()));
            messages.push(message);
            continue;
        }
        messages.push(text.to_string());
    }

    if messages.is_empty() {
        messages.push("nginx -t failed with no output".to_string());
    }
    (messages.join(" | "), culprit)
}

/// Leaves `[emerg] unknown directive "x"` from a line such as
/// `2026/11/25 16:38:46 [emerg] 649#649: unknown directive "x" in /path:12`.
fn clean_stderr(text: &str) -> String {
    let body = text.split(" in ").next().unwrap_or(text).trim();
    if let Some(start) = body.find('[')
        && let Some(close) = body[start..].find("] ")
    {
        let level = &body[start..start + close + 1];
        let rest = &body[start + close + 2..];
        let detail = rest.split_once(": ").map(|(_, m)| m).unwrap_or(rest);
        return format!("{level} {detail}");
    }
    body.trim_start_matches("nginx: ").to_string()
}

/// Last `:<number>` on the line (the nginx format is `... in /path/file:42`).
fn line_number(text: &str) -> Option<usize> {
    let index = text.rfind(':')?;
    text[index + 1..].trim().parse().ok()
}

/// Placeholder the render writes where the generation marker goes. `apply_with` replaces it with a
/// fresh token before the file is written, and the running master has to repeat it back.
const VERSION_MARKER: &str = "GUAITA_PENDING_VERSION";

/// How long a reload has to show up in the running master before the save is reported as not
/// applied. A reload takes milliseconds; this is the patience for a busy box.
const CONFIRM_RELOAD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Asks the running master which generation it is serving, through the administration port.
///
/// Raw HTTP on purpose: one request per save, the answer is a few bytes, and a client pool here
/// would only be another thing to keep alive.
async fn running_version(port: u16) -> Option<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let connect = tokio::net::TcpStream::connect(("127.0.0.1", port));
    let mut stream = tokio::time::timeout(std::time::Duration::from_millis(1000), connect)
        .await
        .ok()?
        .ok()?;
    let request = format!(
        "GET /_guaita/version HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream.write_all(request.as_bytes()),
    )
    .await
    .ok()?
    .ok()?;
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_millis(1500),
        stream.read_to_end(&mut response),
    )
    .await
    .ok()?
    .ok()?;
    let text = String::from_utf8_lossy(&response);
    if !text.starts_with("HTTP/1.1 200") && !text.starts_with("HTTP/1.0 200") {
        return None;
    }
    let body = text.split_once("\r\n\r\n")?.1.trim();
    if body.is_empty() {
        return None;
    }
    Some(body.to_string())
}

fn run_nginx_t(conf: &Path) -> Result<(), String> {
    run_binary_t("nginx", conf)
}

fn run_binary_t(binary: &str, conf: &Path) -> Result<(), String> {
    let out = Command::new(binary)
        .arg("-t")
        .arg("-c")
        .arg(conf)
        .output()
        .map_err(|e| format!("could not run {binary}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).to_string())
}

/// Joins the useful stderr lines of `nginx -t` into a single message.
fn summarize_stderr(stderr: &str) -> String {
    let mut messages: Vec<String> = Vec::new();
    for raw in stderr.lines() {
        let text = raw.trim();
        if text.is_empty()
            || text.starts_with("nginx: configuration file")
            || text.ends_with("is successful")
        {
            continue;
        }
        messages.push(clean_stderr(text));
    }
    if messages.is_empty() {
        messages.push("nginx -t failed with no output".to_string());
    }
    messages.join(" | ")
}

fn run_nginx(args: &[&str], conf: &Path) -> Result<(), String> {
    let out = Command::new("nginx")
        .args(args)
        .arg(conf)
        .output()
        .map_err(|e| format!("could not run nginx: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn nginx_version() -> Option<String> {
    let out = Command::new("nginx").arg("-v").output().ok()?;
    let text = String::from_utf8_lossy(&out.stderr);
    text.lines().next().map(|line| line.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str, hostname: &str, snippet: &str) -> Host {
        Host {
            id: id.to_string(),
            hostname: hostname.to_string(),
            aliases: vec![],
            upstream: "http://127.0.0.1:3000".to_string(),
            upstreams: vec![],
            balance: crate::hosts::Balance::RoundRobin,
            response: ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            enabled: true,
            snippet: snippet.to_string(),
            is_default: false,
            ..Host::default()
        }
    }

    /// Virtual hosts only: the panel plus one block per enabled host (and a redirect block
    /// when TLS is forced). The stub_status listener is not one of them.
    fn vhost_blocks(text: &str) -> usize {
        text.lines().filter(|line| *line == "    server {").count()
    }

    fn config() -> NginxConfig {
        NginxConfig::new(
            PathBuf::from("/tmp/guaita-test/nginx.conf"),
            PathBuf::from("/tmp/guaita-test/app.sock"),
            8090,
            3080,
            3000,
            None,
            PathBuf::from("/tmp/guaita-test"),
            8091,
            8443,
            PathBuf::from("/tmp/guaita-test/certs"),
            PathBuf::from("/tmp/guaita-test/acme"),
        )
    }

    #[test]
    fn a_tunneled_host_does_not_redirect_to_https() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.tls = true;
        web.force_https = true;
        web.tunnel = true;
        let (text, _) = config.render_with(
            &[web.clone()],
            None,
            &[],
            &LogPrefs::default(),
            &Default::default(),
        );
        assert!(
            !text.contains("return 301 https://$host$request_uri;"),
            "{text}"
        );
        // Panel + the host block: the tunnel removes the extra HTTP-only block.
        let blocks = text.lines().filter(|line| *line == "    server {").count();
        assert_eq!(blocks, 2, "{text}");

        // Without the tunnel the same host redirects: that is what the flag suppresses.
        web.tunnel = false;
        let (text, _) =
            config.render_with(&[web], None, &[], &LogPrefs::default(), &Default::default());
        assert!(
            text.contains("return 301 https://$host$request_uri;"),
            "{text}"
        );
    }

    #[test]
    fn the_active_tunnel_adds_real_ip_for_cloudflare_only() {
        let config = config();
        let hosts = [host("web", "web.local", "http://127.0.0.1:3000")];
        let (text, _) =
            config.render_with(&hosts, None, &[], &LogPrefs::default(), &Default::default());
        assert!(!text.contains("real_ip_header"), "{text}");

        let tunnel = crate::tunnel::TunnelPrefs {
            enabled: true,
            tunnel_id: "8-4-4-4-12".to_string(),
            credentials_file: "/data/cloudflared/tunnel.json".to_string(),
            source: "127.0.0.1".to_string(),
            ..Default::default()
        };
        let (text, _) = config.render_with(&hosts, None, &[], &LogPrefs::default(), &tunnel);
        assert!(text.contains("set_real_ip_from 127.0.0.1;"), "{text}");
        assert!(text.contains("real_ip_header CF-Connecting-IP;"), "{text}");
    }

    #[test]
    fn limits_and_auth_are_rendered_per_host() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.tls = true;
        web.limits = crate::hosts::Limits {
            rps: 10,
            burst: 20,
            connections: 8,
            dry_run: true,
            ..Default::default()
        };
        web.forward_auth = crate::hosts::ForwardAuth {
            url: "http://127.0.0.1:4181/verify".to_string(),
            login_url: "https://auth.local/login".to_string(),
            timeout_ms: 1500,
        };
        web.client_tls = crate::hosts::ClientTls {
            mode: crate::hosts::ClientTlsMode::Required,
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            headers: true,
        };
        let text = config.render_config(&[web]);
        assert!(
            text.contains("limit_req_zone $guaita_limit_key zone=guaita_rl_web:10m rate=10r/s;"),
            "{text}"
        );
        assert!(text.contains("limit_conn_zone $guaita_limit_key zone=guaita_cl_web:10m;"));
        assert!(text.contains("limit_req zone=guaita_rl_web burst=20 nodelay;"));
        assert!(text.contains("limit_req_dry_run on;"));
        assert!(text.contains("limit_conn guaita_cl_web 8;"));
        assert!(text.contains("limit_req_status 429;"));
        assert!(text.contains("limit_conn_status 429;"));
        assert!(text.contains("\n        http2 on;\n"), "{text}");
        assert!(text.contains("\n        gzip on;\n"));
        assert!(text.contains("auth_request /_guaita_forward_auth;"));
        assert!(text.contains("location = /_guaita_forward_auth {"));
        assert!(
            text.contains(
                "return 302 https://auth.local/login?rd=$scheme://$http_host$request_uri;"
            ),
            "{text}"
        );
        assert!(text.contains("ssl_verify_client on;"));
        assert!(text.contains("X-Client-Verify"));
        // The private ranges and never-block addresses are not throttled: empty key in the map.
        assert!(text.contains("geo $guaita_local {"));
        assert!(text.contains("map $guaita_local $guaita_limit_key {"));
        assert!(text.contains("        1 \"\";"));
    }

    #[test]
    fn a_visitor_limit_gets_its_own_zone_and_key() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.limits = crate::hosts::Limits {
            rps: 50,
            burst: 100,
            connections: 20,
            profile_rps: 6,
            profile_burst: 12,
            profile_connections: 4,
            dry_run: false,
        };
        let text = config.render_config(&[web]);

        // Its own key: the cookie, and empty for the local networks (the allowlist wins).
        assert!(
            text.contains("map \"$guaita_local:$guaita_profile_id\" $guaita_profile_limit_key {"),
            "{text}"
        );
        assert!(text.contains("\"~^0:.+$\" $guaita_profile_id;"), "{text}");
        assert!(
            text.contains(
                "limit_req_zone $guaita_profile_limit_key zone=guaita_prl_web:10m rate=6r/s;"
            ),
            "{text}"
        );
        assert!(
            text.contains("limit_conn_zone $guaita_profile_limit_key zone=guaita_pcl_web:10m;"),
            "{text}"
        );
        assert!(
            text.contains("limit_req zone=guaita_prl_web burst=12 nodelay;"),
            "{text}"
        );
        assert!(text.contains("limit_conn guaita_pcl_web 4;"), "{text}");
        // Two zones, one status line: nginx takes `limit_req_status` once per location.
        assert_eq!(
            text.matches("\n        limit_req_status 429;").count(),
            1,
            "{text}"
        );
        assert_eq!(
            text.matches("\n        limit_conn_status 429;").count(),
            1,
            "{text}"
        );
        // No host serves the panel, so `$guaita_local` is only there for the limit key.
        assert!(text.contains("geo $guaita_local {"), "{text}");
        assert!(!text.contains("$guaita_panel_blocked"), "{text}");
        // The traffic log now carries the cookie, which is what names a visitor from the log.
        assert!(text.contains("\"vid\":\"$cookie_guaita_vid\""), "{text}");
    }

    #[test]
    fn without_burst_the_rate_still_rejects() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.limits.rps = 3;
        // nginx rejects `burst=0`; the floor is 1, which still returns 429 on excess.
        let text = config.render_config(&[web]);
        assert!(
            text.contains("limit_req zone=guaita_rl_web burst=1 nodelay;"),
            "{text}"
        );
    }

    #[test]
    fn http2_can_be_turned_off_except_for_grpc() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.tls = true;
        web.http2 = false;
        let text = config.render_config(&[web.clone()]);
        assert!(!text.contains("http2 on;"), "{text}");

        web.grpc = true;
        let text = config.render_config(&[web]);
        assert!(text.contains("http2 on;"), "{text}");
    }

    #[test]
    fn the_traffic_log_carries_what_the_panel_needs() {
        let text = config().render_config(&[host("web", "web.local", "")]);
        assert!(text.contains("log_format guaita escape=json "), "{text}");
        for field in [
            "\"ts\":$msec",
            "\"status\":$status",
            "\"in\":$request_length",
            "\"proto\":\"$server_protocol\"",
            "\"tls\":\"$ssl_protocol\"",
            "\"us\":\"$upstream_status\"",
            "\"rt\":$request_time",
            "\"ut\":\"$upstream_response_time\"",
            "\"method\":\"$request_method\"",
            "\"uri\":\"$uri\"",
            "\"ip\":\"$remote_addr\"",
            // The rules read the log too: the agent and the query travel with the line.
            "\"ua\":\"$http_user_agent\"",
            "\"qs\":\"$args\"",
            // Access logs and the IP inspector read these too.
            "\"ref\":\"$http_referer\"",
            "\"user\":\"$remote_user\"",
            "\"conn\":\"$connection\"",
        ] {
            assert!(text.contains(field), "{field} missing from {text}");
        }
        assert!(text.contains("nginx-traffic.log guaita;"), "{text}");
    }

    #[test]
    fn access_logs_can_be_turned_off() {
        let streams = vec![crate::streams::StreamProxy {
            id: "pg".into(),
            name: "Postgres".into(),
            listen_port: 5432,
            protocol: crate::streams::StreamProtocol::Tcp,
            targets: vec!["10.0.0.8:5432".into()],
            balance: crate::streams::StreamBalance::RoundRobin,
            proxy_protocol: false,
            allow: vec![],
            deny: vec![],
            limit_conn: 0,
            countries: vec![],
            enabled: true,
            created_at_ms: 0,
        }];
        let prefs = LogPrefs {
            access: false,
            traffic: false,
            stream: false,
            error: false,
            alert_percent: 90,
            history: false,
        };
        let text = config()
            .render_with(
                &[host("web", "web.local", "")],
                None,
                &streams,
                &prefs,
                &Default::default(),
            )
            .0;
        assert!(text.contains("error_log /dev/null warn;"), "{text}");
        assert!(!text.contains("nginx-access.log"), "{text}");
        assert!(!text.contains("nginx-traffic.log"), "{text}");
        assert!(!text.contains("log_format guaita "), "{text}");
        assert!(!text.contains("stream-access.log"), "{text}");
        // Both access logs off: one explicit off in http{}, one in stream{}.
        assert_eq!(text.matches("\n    access_log off;").count(), 2, "{text}");
    }

    #[test]
    fn traffic_history_only_continues_while_the_access_log_is_off() {
        let prefs = LogPrefs {
            access: false,
            ..LogPrefs::default()
        };
        let text = config()
            .render_with(
                &[host("web", "web.local", "")],
                None,
                &[],
                &prefs,
                &Default::default(),
            )
            .0;
        assert!(!text.contains("nginx-access.log"), "{text}");
        assert!(text.contains("nginx-traffic.log guaita;"), "{text}");
        assert!(!text.contains("\n    access_log off;"), "{text}");
    }

    #[test]
    fn upstream_options_and_headers_are_rendered() {
        let mut web = host("web", "web.local", "");
        web.inspect = false;
        web.upstream = "https://10.0.0.5:8443".to_string();
        web.upstream_options = UpstreamOptions {
            connect_timeout_ms: 2_500,
            read_timeout_ms: 30_000,
            send_timeout_ms: 10_000,
            max_body_kib: 51_200,
            verify_tls: false,
            sni: "app.internal".to_string(),
            retry_next: true,
        };
        web.headers = vec![
            Header {
                name: "X-Api-Key".into(),
                value: "secret".into(),
                response: false,
            },
            Header {
                name: "X-Frame-Options".into(),
                value: "DENY".into(),
                response: true,
            },
        ];
        let text = config().render_config(&[web]);
        assert!(text.contains("client_max_body_size 51200k;"), "{text}");
        assert!(text.contains("proxy_connect_timeout 2500ms;"), "{text}");
        assert!(text.contains("proxy_read_timeout 30000ms;"), "{text}");
        assert!(text.contains("proxy_send_timeout 10000ms;"), "{text}");
        assert!(text.contains("proxy_ssl_server_name on;"), "{text}");
        assert!(text.contains("proxy_ssl_verify off;"), "{text}");
        assert!(text.contains("proxy_ssl_name app.internal;"), "{text}");
        assert!(
            text.contains("proxy_set_header X-Api-Key \"secret\";"),
            "{text}"
        );
        assert!(
            text.contains("add_header X-Frame-Options \"DENY\" always;"),
            "{text}"
        );
    }

    #[test]
    fn a_host_without_a_body_limit_gets_the_ten_mebibyte_default() {
        let web = host("web", "web.local", "");
        let text = config().render_config(&[web]);
        assert!(
            text.contains("client_max_body_size 10240k;"),
            "a host that never chose a limit must not fall back to nginx's 1 MiB: {text}"
        );
    }

    #[test]
    fn a_location_that_leaves_the_body_limit_alone_inherits_the_hosts() {
        let mut web = host("web", "web.local", "");
        web.upstream_options.max_body_kib = 204_800; // 200 MiB on the host
        web.locations = vec![crate::hosts::Location {
            path: "/api".into(),
            upstream: "http://10.0.0.9:8080".into(),
            access: crate::hosts::LocationAccess::Proxy,
            strip_prefix: false,
            options: UpstreamOptions::default(),
        }];
        let text = config().render_config(&[web]);
        assert_eq!(
            text.matches("client_max_body_size").count(),
            1,
            "a location left at 0 must not emit its own directive: {text}"
        );
        assert!(text.contains("client_max_body_size 204800k;"), "{text}");
    }

    #[test]
    fn a_snippet_that_sets_the_body_limit_is_not_duplicated() {
        let web = host("web", "web.local", "client_max_body_size 64m;");
        let text = config().render_config(&[web]);
        assert_eq!(
            text.matches("client_max_body_size").count(),
            1,
            "the snippet and the default must not both reach nginx: {text}"
        );
        assert!(text.contains("client_max_body_size 64m;"), "{text}");
    }

    #[test]
    fn verifying_the_upstream_uses_the_system_bundle() {
        let mut web = host("web", "web.local", "");
        web.inspect = false;
        web.upstream = "https://app.local:8443".to_string();
        let text = config().render_config(&[web]);
        assert!(text.contains("proxy_ssl_verify on;"), "{text}");
        assert!(
            text.contains("proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;"),
            "{text}"
        );
    }

    #[test]
    fn stripping_the_prefix_adds_the_slash_to_proxy_pass() {
        let mut web = host("web", "web.local", "");
        web.locations = vec![crate::hosts::Location {
            path: "/api".into(),
            upstream: "http://10.0.0.5:8080".into(),
            access: crate::hosts::LocationAccess::Proxy,
            strip_prefix: true,
            options: Default::default(),
        }];
        let text = config().render_config(&[web]);
        assert!(text.contains("proxy_pass http://10.0.0.5:8080/;"), "{text}");
    }

    #[test]
    fn with_inspection_headers_still_apply_but_timeouts_do_not() {
        let mut web = host("web", "web.local", "");
        web.inspect = true;
        web.upstream_options.connect_timeout_ms = 1_000;
        web.headers.push(Header {
            name: "X-Api-Key".into(),
            value: "secret".into(),
            response: false,
        });
        let text = config().render_config(&[web]);
        assert!(text.contains("proxy_pass http://unix:"), "{text}");
        assert!(!text.contains("proxy_connect_timeout 1000ms;"), "{text}");
        assert!(
            text.contains("proxy_set_header X-Api-Key \"secret\";"),
            "{text}"
        );
    }

    #[test]
    fn the_render_blocks_banned_ips_before_the_upstream() {
        let text = config().render_config(&[host("web", "web.local", "")]);
        // The map lives in `http{}` and is included with an absolute path.
        assert!(text.contains("geo $guaita_blocked {"), "{text}");
        assert!(text.contains("/tmp/guaita-test/bans.map"), "{text}");
        // The `if` only with `return`, the safe use in nginx.
        assert!(
            text.contains("if ($guaita_blocked) { return 403; }"),
            "{text}"
        );
        // The panel does not block itself.
        let panel_at = text.find("location /admin/api/").expect("panel");
        let ban_at = text.find("if ($guaita_blocked)").expect("ban");
        assert!(
            ban_at > panel_at,
            "the if must land on the vhosts, not on the panel"
        );

        // The visitor id is read from the signed cookie for limits and the challenge map; the
        // signature and the client binding are checked by the core. No ban-by-cookie map remains.
        assert!(
            text.contains("map $cookie_guaita_vid $guaita_profile_id {"),
            "{text}"
        );
        assert!(
            text.contains(
                "\"~^v2\\.(?<guaita_vid>[0-9a-f]{32})\\.[0-9a-f]{16}\\.[0-9a-f]{16}$\" $guaita_vid;"
            ),
            "{text}"
        );
        assert!(!text.contains("guaita_profile_blocked"), "{text}");
        assert!(!text.contains("profiles.map"), "{text}");
        // A capture named `pid` collides with nginx's own variable and breaks the whole config.
        assert!(!text.contains("(?<pid>"), "{text}");

        // The challenge: 418 at the edge, the core behind a named location, the maps in http{}.
        assert!(text.contains("geo $guaita_challenged {"), "{text}");
        assert!(text.contains("/tmp/guaita-test/challenge.map"), "{text}");
        assert!(
            text.contains("if ($guaita_challenged) { return 418; }"),
            "{text}"
        );
        assert!(
            text.contains("map $guaita_profile_id $guaita_challenged_vid {"),
            "{text}"
        );
        assert!(
            text.contains("/tmp/guaita-test/challenges_vid.map"),
            "{text}"
        );
        assert!(
            text.contains("if ($guaita_challenged_vid) { return 418; }"),
            "{text}"
        );
        assert!(
            text.contains("error_page 418 = @guaita_challenge;"),
            "{text}"
        );
        assert!(text.contains("location @guaita_challenge {"), "{text}");
        assert!(
            text.contains("proxy_set_header X-Guaita-Challenge 1;"),
            "{text}"
        );
    }

    #[test]
    fn the_panel_host_keeps_bans_off_the_local_networks_only() {
        // The documented way to put the panel behind TLS: a normal host to the administration
        // port. From the LAN it is the operator's way back in; from the internet a banned address
        // stays out, or the exemption would leave the sign-in open to whoever got blocked.
        let mut panel = host("panel", "panel.local", "");
        panel.upstream = "http://127.0.0.1:8090".to_string();
        let web = host("web", "web.local", "");
        let text = config().render_config(&[panel.clone(), web]);
        assert!(text.contains("geo $guaita_local {"), "{text}");
        assert!(
            text.contains("map \"$guaita_blocked:$guaita_local\" $guaita_panel_blocked {"),
            "{text}"
        );
        assert!(
            text.contains("if ($guaita_panel_blocked) { return 403; }"),
            "{text}"
        );
        assert!(!text.contains("$guaita_panel_profile_blocked"), "{text}");
        assert!(
            text.contains(
                "map \"$guaita_challenged_vid:$guaita_local\" $guaita_panel_challenged_vid {"
            ),
            "{text}"
        );
        assert!(
            text.contains("if ($guaita_panel_challenged_vid) { return 418; }"),
            "{text}"
        );
        // The ordinary host keeps the plain ban check.
        assert!(
            text.contains("if ($guaita_blocked) { return 403; }"),
            "{text}"
        );

        // Any other port is ordinary traffic and keeps the ban as it was.
        panel.upstream = "http://127.0.0.1:8091".to_string();
        let text = config().render_config(&[panel.clone()]);
        assert!(
            text.contains("if ($guaita_blocked) { return 403; }"),
            "{text}"
        );
        // Without a panel host the local map is not rendered at all.
        assert!(!text.contains("$guaita_panel_blocked"), "{text}");
        assert!(!text.contains("geo $guaita_local"), "{text}");
    }

    #[test]
    fn force_https_redirects_and_leaves_a_single_plain_listener() {
        let mut web = host("web", "web.local", "");
        web.tls = true;
        web.force_https = true;
        web.hsts = true;
        let text = config().render_config(&[web]);
        assert!(
            text.contains("return 301 https://$host$request_uri;"),
            "{text}"
        );
        // One HTTP block that redirects and another HTTPS one with the app: 8091 appears only once.
        assert_eq!(text.matches("listen 8091").count(), 1, "{text}");
        assert_eq!(text.matches("listen 8443 ssl").count(), 1, "{text}");
        assert_eq!(vhost_blocks(&text), 3, "{text}");
        assert!(
            text.contains("add_header Strict-Transport-Security \"max-age=31536000\" always;"),
            "{text}"
        );
        // The ACME challenge still goes out over HTTP before the redirect.
        let redirect = text.find("return 301 https://$host$request_uri;").unwrap();
        let challenge = text.find("/.well-known/acme-challenge/").unwrap();
        assert!(challenge < redirect, "the challenge comes before the 301");
    }

    #[test]
    fn ocsp_adds_stapling_and_resolver() {
        let mut web = host("web", "web.local", "");
        web.tls = true;
        web.ocsp = true;
        let text = config().render_config(&[web]);
        assert!(text.contains("ssl_stapling on;"), "{text}");
        assert!(text.contains("ssl_stapling_verify on;"), "{text}");
        assert!(
            text.contains("ssl_trusted_certificate /tmp/guaita-test/certs/web/fullchain.pem;"),
            "{text}"
        );
        assert!(
            text.contains("resolver 1.1.1.1 9.9.9.9 valid=300s;"),
            "{text}"
        );

        // Without OCSP no resolver is added: no DNS is needed.
        let plain = host("web", "web.local", "");
        assert!(
            !config()
                .render_config(&[plain])
                .contains("resolver 1.1.1.1")
        );
    }

    #[test]
    fn the_access_list_sets_auth_basic_and_ip_rules() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::access::AccessStore::load(&dir.path().join("access.json"));
        let user = store
            .upsert_user(
                crate::access::AccessUser {
                    id: String::new(),
                    name: "ana".into(),
                    hash: String::new(),
                    created_at_ms: 0,
                },
                Some("clave-larga"),
            )
            .unwrap();
        let list = store
            .upsert_list(crate::access::AccessList {
                id: String::new(),
                name: "internos".into(),
                users: vec![user.id.clone()],
                allow: vec!["10.0.0.0/8".into()],
                deny: vec!["203.0.113.7".into()],
            })
            .unwrap();

        let mut web = host("web", "web.local", "");
        web.access_lists = vec![list.id.clone()];
        let text = config()
            .render_with(
                &[web],
                Some(&store),
                &[],
                &LogPrefs::default(),
                &Default::default(),
            )
            .0;
        assert!(text.contains("auth_basic \"guaita\";"), "{text}");
        assert!(
            text.contains("auth_basic_user_file /tmp/guaita-test/access/web.htpasswd;"),
            "{text}"
        );
        assert!(text.contains("allow 10.0.0.0/8;"), "{text}");
        assert!(text.contains("deny 203.0.113.7;"), "{text}");
        assert!(text.contains("deny all;"), "{text}");
        // With allowed IPs and users, the allowed IP needs no password.
        assert!(text.contains("satisfy any;"), "{text}");
        // Let's Encrypt cannot authenticate: the challenge stays out.
        assert!(text.contains("auth_basic off;"), "{text}");
        assert!(text.contains("allow all;"), "{text}");
    }

    #[test]
    fn custom_locations_come_before_the_root_location() {
        let mut web = host("web", "web.local", "");
        web.locations = vec![
            crate::hosts::Location {
                path: "/api".into(),
                upstream: "http://10.0.0.5:8080".into(),
                access: crate::hosts::LocationAccess::Proxy,
                strip_prefix: false,
                options: Default::default(),
            },
            crate::hosts::Location {
                path: "= /salud".into(),
                upstream: "unix:/run/salud.sock".into(),
                access: crate::hosts::LocationAccess::Proxy,
                strip_prefix: false,
                options: Default::default(),
            },
        ];
        let text = config().render_config(&[web]);
        assert!(text.contains("location ^~ /api {"), "{text}");
        assert!(text.contains("proxy_pass http://10.0.0.5:8080;"), "{text}");
        assert!(text.contains("location = /salud {"), "{text}");
        assert!(
            text.contains("proxy_pass http://unix:/run/salud.sock:/;"),
            "{text}"
        );
        let custom = text.find("location ^~ /api {").unwrap();
        let root = text.find("\n        location / {").unwrap();
        assert!(custom < root, "custom ones come before location /");
    }

    #[test]
    fn layer_4_proxies_go_in_their_stream_block() {
        let streams = vec![
            crate::streams::StreamProxy {
                id: "pg".into(),
                name: "Postgres".into(),
                listen_port: 5432,
                protocol: crate::streams::StreamProtocol::Tcp,
                targets: vec!["10.0.0.5:5432".into(), "10.0.0.6:5432".into()],
                balance: crate::streams::StreamBalance::LeastConn,
                proxy_protocol: false,
                allow: vec![],
                deny: vec![],
                limit_conn: 0,
                countries: vec![],
                enabled: true,
                created_at_ms: 0,
            },
            crate::streams::StreamProxy {
                id: "dns".into(),
                name: "DNS".into(),
                listen_port: 5353,
                protocol: crate::streams::StreamProtocol::Udp,
                targets: vec!["10.0.0.7:53".into()],
                balance: crate::streams::StreamBalance::RoundRobin,
                proxy_protocol: true,
                allow: vec![],
                deny: vec![],
                limit_conn: 0,
                countries: vec![],
                enabled: true,
                created_at_ms: 0,
            },
            crate::streams::StreamProxy {
                id: "apagado".into(),
                name: "Apagado".into(),
                listen_port: 6379,
                protocol: crate::streams::StreamProtocol::Tcp,
                targets: vec!["10.0.0.8:6379".into()],
                balance: crate::streams::StreamBalance::RoundRobin,
                proxy_protocol: false,
                allow: vec![],
                deny: vec![],
                limit_conn: 0,
                countries: vec![],
                enabled: false,
                created_at_ms: 0,
            },
        ];
        let text = config()
            .render_with(
                &[host("web", "web.local", "")],
                None,
                &streams,
                &LogPrefs::default(),
                &Default::default(),
            )
            .0;
        assert!(text.contains("\nstream {"), "{text}");
        // Not a single hardcoded path outside the data root: the render must validate on any
        // machine, not only where /data exists (that was the first CI failure).
        assert!(
            !text.contains("/data/"),
            "hardcoded path in the render:\n{text}"
        );
        assert!(text.contains("upstream guaita_stream_pg {"), "{text}");
        assert!(text.contains("least_conn;"), "{text}");
        assert!(
            text.contains("map \"$guaita_stream_blocked\" $guaita_stream_0_target {"),
            "{text}"
        );
        assert!(text.contains("        default guaita_stream_pg;"), "{text}");
        assert!(
            text.contains("        proxy_pass $guaita_stream_0_target;"),
            "{text}"
        );
        assert!(text.contains("listen 5353 udp;"), "{text}");
        assert!(text.contains("proxy_protocol on;"), "{text}");
        // A single target goes through its map default, with no upstream.
        assert!(text.contains("        default 10.0.0.7:53;"), "{text}");
        assert!(
            text.contains("        proxy_pass $guaita_stream_1_target;"),
            "{text}"
        );
        // Disabled ones are not served.
        assert!(!text.contains("6379"), "{text}");
        // The http block comes first and the file still has a single http{}.
        assert_eq!(text.matches("\nstream {").count(), 1);
    }

    #[test]
    fn with_a_static_panel_nginx_serves_it_from_disk() {
        let nginx = NginxConfig::new(
            PathBuf::from("/tmp/guaita-test/nginx.conf"),
            PathBuf::from("/tmp/guaita-test/app.sock"),
            8090,
            3080,
            3000,
            Some(PathBuf::from("/usr/share/guaita/panel")),
            PathBuf::from("/tmp/guaita-test"),
            8091,
            8443,
            PathBuf::from("/tmp/guaita-test/certs"),
            PathBuf::from("/tmp/guaita-test/acme"),
        );
        let text = nginx.render_config(&[host("web", "web.local", "")]);
        assert!(text.contains("alias /usr/share/guaita/panel/;"), "{text}");
        assert!(
            text.contains("try_files $uri $uri/ /admin/index.html;"),
            "{text}"
        );
        assert!(
            !text.contains("proxy_pass http://127.0.0.1:3000;"),
            "the panel is served from disk, not proxied to the dev server: {text}"
        );
        assert!(
            text.contains("location = /admin { return 301 /admin/; }"),
            "{text}"
        );
        assert!(text.contains("absolute_redirect off;"), "{text}");
    }

    #[test]
    fn the_panel_redirect_is_relative_so_any_proxy_keeps_the_public_name() {
        // nginx would otherwise make the Location absolute from the `Host` it receives, which
        // behind a host that rewrites `Host` is the upstream's address.
        let text = config().render_config(&[host("web", "web.local", "")]);
        assert!(
            text.contains("location = / { return 302 /admin/; }"),
            "{text}"
        );
        assert!(!text.contains("return 302 $guaita_proto://"), "{text}");
    }

    #[test]
    fn the_admin_reads_the_public_name_from_the_fronting_host() {
        // A host that fronts the panel rewrites `Host` according to its `origin` setting
        // (`internal` sends the app's own address), so the name the browser used has to travel
        // in `X-Forwarded-Host`; the admin block builds the redirect and hands it to the core.
        let text = config().render_config(&[host("web", "web.local", "")]);
        assert!(
            text.contains("map $http_x_forwarded_host $guaita_public_host {"),
            "{text}"
        );
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  $http_host;"),
            "{text}"
        );
        assert!(
            text.contains("proxy_set_header Host              $guaita_host;"),
            "{text}"
        );

        let mut plain = host("plain", "plain.local", "");
        plain.inspect = false;
        let text = config().render_config(&[plain]);
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  $http_host;"),
            "{text}"
        );
    }

    #[test]
    fn the_bans_map_validates_and_deduplicates() {
        let text = bans_map_text(&[
            "1.2.3.4".to_string(),
            " 1.2.3.4 ".to_string(),
            "no-es-una-ip".to_string(),
            "2001:db8::1".to_string(),
            "1.2.3.5; return 200".to_string(),
        ]);
        assert_eq!(text.matches("1.2.3.4 1;").count(), 1, "{text}");
        assert!(text.contains("2001:db8::1 1;"), "{text}");
        assert!(!text.contains("no-es-una-ip"), "{text}");
        // An entry with nginx syntax cannot slip into the map.
        assert!(!text.contains("return 200"), "{text}");
    }

    #[test]
    fn a_stale_pid_file_is_never_signalled() {
        assert!(!is_nginx(""));
        assert!(!is_nginx("abc"));
        assert!(!is_nginx("999999999"));
        // Alive but not nginx: the pid file left by a killed container would point here.
        assert!(!is_nginx(&std::process::id().to_string()));
    }

    #[test]
    fn no_changes_in_the_map_means_no_reload() {
        let dir = tempfile::tempdir().expect("temp");
        let nginx = NginxConfig::new(
            dir.path().join("nginx.conf"),
            dir.path().join("app.sock"),
            8090,
            3080,
            3000,
            None,
            dir.path().to_path_buf(),
            8091,
            8443,
            dir.path().join("certs"),
            dir.path().join("acme"),
        );
        std::fs::write(
            nginx.bans_map_path(),
            bans_map_text(&["1.2.3.4".to_string()]),
        )
        .expect("map");
        // Same set (in a different order): nothing to apply and no nginx to invoke.
        assert!(
            nginx
                .apply_bans(&["1.2.3.4".to_string()], &[], &[])
                .expect("no changes")
                .is_none()
        );
    }

    #[test]
    fn several_targets_without_inspection_go_into_an_upstream_block() {
        let mut host = host("multi", "multi.local", "");
        host.inspect = false;
        host.balance = crate::hosts::Balance::LeastConn;
        host.upstreams = vec![
            crate::hosts::UpstreamTarget {
                url: "http://10.0.0.5:3000".into(),
                weight: 3,
                backup: false,
            },
            crate::hosts::UpstreamTarget {
                url: "http://10.0.0.6:3000".into(),
                weight: 1,
                backup: false,
            },
            crate::hosts::UpstreamTarget {
                url: "https://10.0.0.7:8443".into(),
                weight: 1,
                backup: true,
            },
        ];
        let (text, _) = config().render(&[host]);
        assert!(text.contains("upstream guaita_multi {"), "{text}");
        assert!(text.contains("least_conn;"), "{text}");
        assert!(text.contains("server 10.0.0.5:3000 weight=3;"), "{text}");
        assert!(text.contains("server 10.0.0.6:3000;"), "{text}");
        assert!(text.contains("server 10.0.0.7:8443 backup;"), "{text}");
        assert!(text.contains("proxy_pass http://guaita_multi;"), "{text}");
    }

    #[test]
    fn a_country_policy_cuts_before_the_upstream() {
        let mut web = host("web", "web.local", "");
        web.countries = vec![crate::hosts::CountryPolicy {
            mode: CountryMode::Block,
            list: vec!["ru".into(), "CN".into()],
            action: CountryAction::Block,
        }];
        let (text, _) = config().render(&[web]);
        // One table for everybody, written by the core from the loaded ranges.
        assert!(text.contains("    geo $guaita_country {"), "{text}");
        assert!(text.contains("/tmp/guaita-test/countries.map"), "{text}");
        assert!(
            text.contains("    map $guaita_country $guaita_country_0_0_hit {"),
            "{text}"
        );
        // Normalized to upper case by `normalize_countries`, which the API runs on save.
        assert!(text.contains("        CN 1;"), "{text}");
        assert!(text.contains("        RU 1;"), "{text}");
        assert!(
            text.contains(
                "    map \"${guaita_country_0_0_hit}$guaita_acme_path\" $guaita_country_0_0_cut {"
            ),
            "{text}"
        );
        assert!(
            text.contains("        if ($guaita_country_0_0_cut) { return 403; }"),
            "{text}"
        );
        // The certificate authority validates from wherever it likes: never gated.
        assert!(
            text.contains("    map $request_uri $guaita_acme_path {"),
            "{text}"
        );
        assert!(
            text.contains(r"        ~^/\.well-known/acme-challenge/ 1;"),
            "{text}"
        );
    }

    #[test]
    fn a_host_can_block_one_list_and_challenge_another() {
        let mut web = host("web", "web.local", "");
        web.countries = vec![
            crate::hosts::CountryPolicy {
                mode: CountryMode::Block,
                list: vec!["RU".into()],
                action: CountryAction::Block,
            },
            crate::hosts::CountryPolicy {
                mode: CountryMode::Block,
                list: vec!["IT".into()],
                action: CountryAction::Challenge,
            },
        ];
        let (text, _) = config().render(&[web]);
        // Two decisions, two pairs of maps: blocking one list does not force the other to the
        // same answer, which is the whole point of the list.
        assert!(
            text.contains("    map $guaita_country $guaita_country_0_0_hit {"),
            "{text}"
        );
        assert!(
            text.contains("    map $guaita_country $guaita_country_0_1_hit {"),
            "{text}"
        );
        assert!(
            text.contains(
                r#"    map "${guaita_country_0_1_hit}$guaita_acme_path" $guaita_country_0_1_cut {"#
            ),
            "every policy is exempt on the ACME path: {text}"
        );
        assert!(
            text.contains("        if ($guaita_country_0_0_cut) { return 403; }"),
            "{text}"
        );
        assert!(
            text.contains("        if ($guaita_country_0_1_cut) { return 418; }"),
            "{text}"
        );
        // The lookup itself is still one table for the whole installation.
        assert_eq!(text.matches("geo $guaita_country {").count(), 1, "{text}");
    }

    #[test]
    fn an_allow_list_fails_closed_and_can_send_the_challenge() {
        let mut web = host("web", "web.local", "");
        web.countries = vec![crate::hosts::CountryPolicy {
            mode: CountryMode::Allow,
            list: vec!["ES".into()],
            action: CountryAction::Challenge,
        }];
        let (text, _) = config().render(&[web]);
        // An address the table does not cover is outside an allow-list.
        assert!(text.contains("        default 1;"), "{text}");
        assert!(text.contains("        ES 0;"), "{text}");
        assert!(
            text.contains("        if ($guaita_country_0_0_cut) { return 418; }"),
            "{text}"
        );
        assert!(
            text.contains("        error_page 418 = @guaita_challenge;"),
            "the challenge needs the named location: {text}"
        );
    }

    #[test]
    fn a_host_without_a_country_policy_emits_no_map() {
        let (text, _) = config().render(&[host("web", "web.local", "")]);
        assert!(!text.contains("geo $guaita_country"), "{text}");
        assert!(!text.contains("guaita_acme_path"), "{text}");
    }

    #[test]
    fn the_admin_port_answers_which_configuration_is_served() {
        let (text, _) = config().render(&[host("web", "web.local", "")]);
        assert!(text.contains("location = /_guaita/version {"), "{text}");
        assert!(
            text.contains("GUAITA_PENDING_VERSION"),
            "the render carries the marker that `apply` replaces: {text}"
        );
        assert!(
            text.contains("            allow 127.0.0.1;"),
            "the marker is loopback only: {text}"
        );
    }

    #[test]
    fn every_host_that_nginx_proxies_itself_gets_an_upstream_to_reuse() {
        let mut web = host("web", "web.local", "");
        web.inspect = false;
        let (text, _) = config().render(&[web]);
        assert!(text.contains("upstream guaita_web {"), "{text}");
        assert!(text.contains("server 127.0.0.1:3000;"), "{text}");
        assert!(
            text.contains("keepalive 32;"),
            "an upstream with no keepalive reconnects on every request: {text}"
        );
        assert!(text.contains("proxy_pass http://guaita_web;"), "{text}");
        // The pool is what makes it cheap; without this header nginx keeps sending
        // `Connection: close` and the pool is never used.
        assert!(text.contains("        ''      \"\";"), "{text}");
        assert!(text.contains("        default upgrade;"), "{text}");
    }

    #[test]
    fn a_target_with_a_path_is_proxied_directly_because_a_pool_cannot_carry_it() {
        let mut web = host("web", "web.local", "");
        web.inspect = false;
        web.upstream = "http://127.0.0.1:3000/base".to_string();
        let (text, _) = config().render(&[web]);
        assert!(!text.contains("upstream guaita_web"), "{text}");
        assert!(
            text.contains("proxy_pass http://127.0.0.1:3000/base;"),
            "{text}"
        );
    }

    #[test]
    fn with_inspection_the_core_balances_and_nginx_declares_no_upstream() {
        let mut host = host("multi", "multi.local", "");
        host.upstreams = vec![
            crate::hosts::UpstreamTarget {
                url: "http://10.0.0.5:3000".into(),
                weight: 1,
                backup: false,
            },
            crate::hosts::UpstreamTarget {
                url: "http://10.0.0.6:3000".into(),
                weight: 1,
                backup: false,
            },
        ];
        let (text, _) = config().render(&[host]);
        assert!(!text.contains("upstream guaita_"), "{text}");
        assert!(text.contains("proxy_pass http://unix:"), "{text}");
    }

    #[test]
    fn a_tls_host_listens_on_https_and_uses_its_certificate() {
        let mut secure = host("a", "a.local", "");
        secure.tls = true;
        let (text, _) = config().render(&[secure]);
        assert!(text.contains("listen 8443 ssl"), "{text}");
        assert!(text.contains("ssl_certificate     /tmp/guaita-test/certs/a/fullchain.pem;"));
        assert!(text.contains("ssl_certificate_key /tmp/guaita-test/certs/a/privkey.pem;"));
        assert!(text.contains("ssl_protocols TLSv1.2 TLSv1.3;"));
        // Without TLS no ssl directives show up.
        let (plain, _) = config().render(&[host("b", "b.local", "")]);
        assert!(!plain.contains("ssl_certificate"));
    }

    #[test]
    fn one_block_per_host_plus_the_panel() {
        let (text, spans) = config().render(&[host("a", "a.local", ""), host("b", "b.local", "")]);
        assert_eq!(vhost_blocks(&text), 3);
        // The counters socket is rendered, and it is not one of the counted blocks.
        assert!(
            text.contains("listen unix:/tmp/guaita-test/status.sock;"),
            "{text}"
        );
        assert!(text.contains("stub_status;"), "{text}");
        assert!(spans.is_empty());
        assert!(text.contains("X-Host-Id         a;"));
    }

    #[test]
    fn the_snippet_stays_inside_the_block_and_is_mapped() {
        let snippet = "client_max_body_size 10m;\nadd_header X-Guaita dev always;";
        let (text, spans) = config().render(&[host("a", "a.local", snippet)]);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        let line = text.lines().nth(span.start - 1).unwrap();
        assert_eq!(line, "client_max_body_size 10m;");

        let stderr = format!(
            "nginx: [emerg] unknown directive \"client_max_body_size9\" in /tmp/guaita-test/nginx.conf.tmp:{}\n\
             nginx: configuration file /tmp/guaita-test/nginx.conf.tmp test failed",
            span.start + 1
        );
        let (message, culprit) = map_error(&stderr, &spans);
        assert!(message.contains("snippet of a.local (line 2)"), "{message}");
        assert_eq!(culprit.unwrap().0, "a");
    }

    #[test]
    fn a_grpc_host_opens_http2_and_uses_grpc_pass() {
        let mut grpc = host("a", "grpc.local", "");
        grpc.grpc = true;
        grpc.upstream = "http://127.0.0.1:50051".to_string();
        let (text, _) = config().render(&[grpc]);
        assert!(text.contains("    http2 on;"), "{text}");
        assert!(text.contains("listen 8091 default_server;"), "{text}");
        assert!(
            text.contains("grpc_pass unix:/tmp/guaita-test/app.sock;"),
            "{text}"
        );
        assert!(
            text.contains("grpc_set_header X-Host-Id         a;"),
            "{text}"
        );
        assert!(!text.contains("proxy_pass http://unix:"), "{text}");
    }

    #[test]
    fn a_grpc_host_without_inspection_goes_straight_to_the_upstream() {
        let mut grpc = host("a", "grpc.local", "");
        grpc.grpc = true;
        grpc.inspect = false;
        grpc.upstream = "http://127.0.0.1:50051".to_string();
        let (text, _) = config().render(&[grpc]);
        assert!(text.contains("grpc_pass grpc://127.0.0.1:50051;"), "{text}");
        assert!(!text.contains("grpc_pass unix:"), "{text}");
    }

    #[test]
    fn without_grpc_http2_stays_off() {
        let (text, _) = config().render(&[host("a", "a.local", "")]);
        assert!(text.contains("listen 8091 default_server;"));
        assert!(!text.contains("http2"));
    }

    #[test]
    fn without_a_snippet_the_error_is_left_as_is() {
        let (_text, spans) = config().render(&[host("a", "a.local", "")]);
        let stderr = "nginx: [emerg] unknown directive \"foo\" in /tmp/x.conf:10";
        let (message, culprit) = map_error(stderr, &spans);
        assert!(message.contains("unknown directive"), "{message}");
        assert!(culprit.is_none());
    }

    #[test]
    fn the_default_host_is_the_only_default_server() {
        let mut def = host("default", "_", "");
        def.is_default = true;
        def.response = ResponseMode::NotFound;
        def.upstream.clear();
        let app = host("app", "app.local", "");
        let (text, _) = config().render(&[def, app]);
        // Panel (8090) + default host (8091); the normal host does not repeat it.
        assert_eq!(text.matches("default_server;").count(), 2, "{text}");
        assert!(text.contains("listen 8091 default_server;"), "{text}");
        assert!(text.contains("listen 8091;\n"), "{text}");
    }

    #[test]
    fn non_proxy_modes_answer_without_an_upstream() {
        let mut not_found = host("nf", "nf.local", "");
        not_found.response = ResponseMode::NotFound;
        not_found.upstream.clear();
        let (text, _) = config().render(&[not_found]);
        assert!(text.contains("return 404;"), "{text}");
        assert!(!text.contains("X-Host-Id"), "{text}");

        let mut gone = host("nr", "nr.local", "");
        gone.response = ResponseMode::NoResponse;
        gone.upstream.clear();
        let (text, _) = config().render(&[gone]);
        assert!(text.contains("return 444;"), "{text}");
        assert!(!text.contains("X-Host-Id"), "{text}");

        let mut redir = host("r", "r.local", "");
        redir.response = ResponseMode::Redirect;
        redir.upstream.clear();
        redir.redirect_to = "https://example.com/nuevo".into();
        redir.redirect_code = 301;
        let (text, _) = config().render(&[redir]);
        assert!(
            text.contains("return 301 'https://example.com/nuevo';"),
            "{text}"
        );
        assert!(!text.contains("X-Host-Id"), "{text}");

        let mut html = host("h", "h.local", "");
        html.response = ResponseMode::Html;
        html.upstream.clear();
        html.html = "<h1>hola</h1>\n<p>it's $5</p>".into();
        let (text, _) = config().render(&[html]);
        assert!(text.contains("default_type text/html;"), "{text}");
        assert!(text.contains("return 200 '<h1>hola</h1>"), "{text}");
        assert!(text.contains("<p>it\\'s &#36;5</p>';"), "{text}");
        assert!(!text.contains("X-Host-Id"), "{text}");
    }

    #[test]
    fn public_ports_change_at_runtime() {
        let config = config();
        assert_eq!(config.public_ports(), (8091, 8443));
        config.set_public_ports(80, 443);
        let mut web = host("web", "web.local", "");
        web.tls = true;
        let (rendered, _) = config.render(&[web]);
        assert!(rendered.contains("listen 80 default_server;"), "{rendered}");
        assert!(
            rendered.contains("listen 443 ssl default_server;"),
            "{rendered}"
        );
        assert!(!rendered.contains("listen 8091"), "{rendered}");
    }

    #[test]
    fn identity_headers_are_not_inherited_from_the_client() {
        let config = config();
        let web = host("web", "web.local", "");
        let (text, _) = config.render(&[web]);
        // Without forward-auth or mTLS, an identity header sent by the client is removed
        // instead of reaching the app.
        for name in [
            "X-Auth-Request-User",
            "X-Auth-Request-Email",
            "X-Auth-Request-Groups",
            "X-Client-Verify",
            "X-Client-DN",
        ] {
            let line = format!("proxy_set_header {name} \"\";");
            assert!(text.contains(&line), "{name} missing: {text}");
        }
    }

    #[test]
    fn internal_origin_is_the_apps_address() {
        let config = config();
        let mut web = host("web", "web.local", "");
        web.origin = crate::hosts::Origin {
            mode: OriginMode::Internal,
            value: String::new(),
        };
        // `internal` has to be asked for: the default is the browser's (`external`).
        web.forwarded_host = crate::hosts::ForwardedHost {
            mode: crate::hosts::ForwardedHostMode::Internal,
            value: String::new(),
        };
        let (text, _) = config.render(&[web]);
        // The app sees its own address in Host, Origin and X-Forwarded-Host: a trusted-proxy
        // app resolves the host from the last one, so the three have to agree or every upgrade
        // answers 403 while the page still loads.
        assert!(
            text.contains("map $http_origin $guaita_origin_0 {"),
            "{text}"
        );
        assert!(text.contains("default http://127.0.0.1:3000;"), "{text}");
        assert!(
            text.contains("proxy_set_header Host              127.0.0.1:3000;"),
            "{text}"
        );
        assert!(
            text.contains("proxy_set_header Origin            $guaita_origin_0;"),
            "{text}"
        );
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  127.0.0.1:3000;"),
            "{text}"
        );
    }

    #[test]
    fn the_default_origin_leaves_the_browsers_headers_alone() {
        let config = config();
        let (text, _) = config.render(&[host("web", "web.local", "")]);
        assert!(!text.contains("guaita_origin"), "{text}");
        assert!(
            text.contains("proxy_set_header Host              $http_host;"),
            "{text}"
        );
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  $http_host;"),
            "{text}"
        );
        assert!(!text.contains("proxy_set_header Origin"), "{text}");
    }

    #[test]
    fn external_origin_leaves_the_browsers_untouched() {
        let config = config();
        let mut web = host("web", "web.local", "");
        web.origin = crate::hosts::Origin {
            mode: OriginMode::External,
            value: String::new(),
        };
        let (text, _) = config.render(&[web]);
        assert!(!text.contains("guaita_origin"), "{text}");
        assert!(
            text.contains("proxy_set_header Host              $http_host;"),
            "{text}"
        );
        assert!(!text.contains("proxy_set_header Origin"), "{text}");
    }

    #[test]
    fn a_custom_forwarded_host_wins_and_empty_removes_it() {
        let config = config();
        let mut web = host("web", "web.local", "");
        web.forwarded_host = crate::hosts::ForwardedHost {
            mode: crate::hosts::ForwardedHostMode::Custom,
            value: "app.example.com:8443".to_string(),
        };
        let (text, _) = config.render(&[web.clone()]);
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  app.example.com:8443;"),
            "{text}"
        );

        web.forwarded_host.value = String::new();
        let (text, _) = config.render(&[web]);
        assert!(
            text.contains("proxy_set_header X-Forwarded-Host  \"\";"),
            "{text}"
        );
    }

    #[test]
    fn custom_origin_wins_and_empty_removes_it() {
        let config = config();
        let mut web = host("web", "web.local", "");
        web.origin = crate::hosts::Origin {
            mode: OriginMode::Custom,
            value: "https://app.example.com".to_string(),
        };
        let (text, _) = config.render(&[web.clone()]);
        assert!(
            text.contains("proxy_set_header Origin            https://app.example.com;"),
            "{text}"
        );

        web.origin.value = String::new();
        let (text, _) = config.render(&[web]);
        assert!(
            text.contains("proxy_set_header Origin            \"\";"),
            "{text}"
        );
    }

    #[test]
    fn security_headers_and_hsts_subdomains_render_per_host() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.tls = true;
        web.hsts = true;
        web.hsts_subdomains = true;
        web.security_headers = true;
        web.headers = vec![crate::hosts::Header {
            name: "X-Frame-Options".to_string(),
            value: "DENY".to_string(),
            response: true,
        }];
        let text = config.render_config(&[web]);
        assert!(
            text.contains("max-age=31536000; includeSubDomains"),
            "{text}"
        );
        assert!(text.contains("proxy_hide_header Server;"));
        assert!(text.contains("proxy_hide_header X-Powered-By;"));
        assert!(text.contains("add_header X-Content-Type-Options \"nosniff\" always;"));
        assert!(
            text.contains("add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;")
        );
        // A custom X-Frame-Options wins over the built-in one.
        assert!(text.contains("add_header X-Frame-Options \"DENY\" always;"));
        assert!(!text.contains("add_header X-Frame-Options \"SAMEORIGIN\" always;"));
        assert_eq!(text.matches("add_header X-Frame-Options").count(), 1);
    }

    #[test]
    fn private_paths_can_be_lan_only_or_denied() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.locations = vec![
            crate::hosts::Location {
                path: "/admin".to_string(),
                upstream: String::new(),
                access: LocationAccess::LanOnly,
                strip_prefix: false,
                options: Default::default(),
            },
            crate::hosts::Location {
                path: "/private".to_string(),
                upstream: String::new(),
                access: LocationAccess::Deny,
                strip_prefix: false,
                options: Default::default(),
            },
        ];
        let text = config.render_config(&[web]);
        assert!(text.contains("location ^~ /admin {"), "{text}");
        assert!(text.contains("allow 192.168.0.0/16;"), "{text}");
        assert!(text.contains("deny all;"), "{text}");
        assert!(text.contains("location ^~ /private {"), "{text}");
        assert!(text.contains("            return 403;"), "{text}");
    }

    #[test]
    fn a_country_policy_can_drop_the_connection() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.countries = vec![CountryPolicy {
            mode: CountryMode::Block,
            list: vec!["RU".to_string()],
            action: CountryAction::Drop,
        }];
        let text = config.render_config(&[web]);
        assert!(
            text.contains("if ($guaita_country_0_0_cut) { return 444; }"),
            "{text}"
        );
    }

    #[test]
    fn unknown_sni_is_refused_without_showing_a_certificate() {
        let config = config();
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.tls = true;
        let text = config.render_config(&[Host::default_host(), web]);
        assert!(text.contains("ssl_reject_handshake on;"), "{text}");
        assert!(text.contains("listen 8443 ssl default_server;"), "{text}");
    }

    #[test]
    fn network_guards_render_into_the_maps_and_the_real_ip_lines() {
        let config = config();
        config.set_guards(crate::net::RenderGuards {
            never_block: vec!["203.0.113.7".to_string()],
            trusted_proxies: vec!["172.18.0.2/32".to_string()],
            hidden: vec!["172.17.0.1".to_string()],
            gateway_as_lan: false,
        });
        let mut web = host("web", "web.local", "http://127.0.0.1:3000");
        web.limits.rps = 10;
        web.countries = vec![CountryPolicy {
            mode: CountryMode::Block,
            list: vec!["RU".to_string()],
            action: CountryAction::Block,
        }];
        let text = config.render_config(&[Host::default_host(), web]);
        assert!(text.contains("set_real_ip_from 172.18.0.2/32;"), "{text}");
        assert!(text.contains("real_ip_header X-Forwarded-For;"), "{text}");
        assert!(text.contains("       172.17.0.1 0;"), "{text}");
        assert!(text.contains("       203.0.113.7 1;"), "{text}");
        assert!(text.contains("geo $guaita_never_block {"), "{text}");
        assert!(
            text.contains("map \"$guaita_blocked:$guaita_never_block\" $guaita_blocked_eff {"),
            "{text}"
        );
        assert!(
            text.contains("if ($guaita_blocked_eff) { return 403; }"),
            "{text}"
        );
        assert!(text.contains("map \"${guaita_country_1_0_hit}$guaita_acme_path:$guaita_never_block\" $guaita_country_1_0_cut {"), "{text}");
    }

    #[test]
    fn layer_4_proxies_carry_address_rules_limits_and_countries() {
        let streams = vec![crate::streams::StreamProxy {
            id: "pg".into(),
            name: "Postgres".into(),
            listen_port: 5432,
            protocol: crate::streams::StreamProtocol::Tcp,
            targets: vec!["10.0.0.5:5432".into()],
            balance: crate::streams::StreamBalance::RoundRobin,
            proxy_protocol: false,
            allow: vec!["10.0.0.0/8".into()],
            deny: vec!["10.0.0.9".into()],
            limit_conn: 4,
            countries: vec![crate::hosts::CountryPolicy {
                mode: crate::hosts::CountryMode::Block,
                list: vec!["RU".into()],
                action: crate::hosts::CountryAction::Block,
            }],
            enabled: true,
            created_at_ms: 0,
        }];
        let text = config()
            .render_with(
                &[host("web", "web.local", "http://127.0.0.1:3000")],
                None,
                &streams,
                &LogPrefs::default(),
                &Default::default(),
            )
            .0;
        assert!(text.contains("geo $guaita_stream_blocked {"), "{text}");
        assert!(
            text.contains("limit_conn_zone $guaita_stream_client_key zone=guaita_stream_0:10m;"),
            "{text}"
        );
        assert!(text.contains("geo $guaita_stream_country {"), "{text}");
        assert!(
            text.contains("    map $guaita_stream_country guaita_sc_0_0_hit {"),
            "{text}"
        );
        assert!(text.contains("        allow 10.0.0.0/8;"), "{text}");
        assert!(text.contains("        deny 10.0.0.9;"), "{text}");
        assert!(text.contains("        deny all;"), "{text}");
        assert!(
            text.contains(
                "map \"$guaita_stream_blocked:$guaita_sc_0_0_hit\" $guaita_stream_0_target {"
            ),
            "{text}"
        );
        assert!(text.contains("stream-sink.sock"), "{text}");
        assert!(
            text.contains("        limit_conn guaita_stream_0 4;"),
            "{text}"
        );
    }
}
