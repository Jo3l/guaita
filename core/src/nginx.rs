// SPDX-License-Identifier: GPL-3.0-only
//! Generador y aplicador de la configuracion de nginx.
//!
//! Pipeline obligatorio: render a `.tmp` -> `nginx -t` sobre el fichero completo -> `rename`
//! atomico -> reload. Si algo falla se conserva la configuracion anterior, el error se devuelve
//! al panel y el host culpable queda marcado; nunca se deja el proxy a medias.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::hosts::{Host, ResponseMode};

#[derive(Debug, Clone, Default, Serialize)]
pub struct State {
    pub generation: u64,
    pub last_error: Option<String>,
    pub last_applied_ms: Option<u64>,
    pub server_blocks: usize,
    /// IPs activas en el mapa `geo` del borde.
    pub banned_ips: usize,
    pub version: Option<String>,
    pub running: bool,
    pub conf_path: String,
    /// Error por host (`id` -> mensaje), vaciado cuando la configuracion vuelve a ser valida.
    pub host_errors: HashMap<String, String>,
}

/// Tramo de lineas del fichero generado que ocupa el snippet de un host.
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
    /// Panel estático ya generado. `None` = proxy al servidor de desarrollo de Nuxt.
    panel_dir: Option<PathBuf>,
    /// Raíz de los datos: de aquí cuelgan `logs/` y `nginx/tmp/`. Sin esto, el render no puede
    /// apuntar a otro sitio (`GUAITA_DATA_DIR`) ni validarse fuera de una instalación real.
    data_dir: PathBuf,
    /// Puertos públicos mutables en caliente desde Networking.
    hosts_port: AtomicU16,
    https_port: AtomicU16,
    certs_dir: PathBuf,
    /// Raíz que nginx publica para los retos ACME.
    acme_root: PathBuf,
    socket: PathBuf,
    state: Mutex<State>,
}

/// `http://host:puerto` → `host:puerto`, que es lo que nginx admite en un `server` del bloque
/// `upstream`. Un `unix:` se queda igual.
fn upstream_server(url: &str) -> String {
    let url = url.trim();
    if url.starts_with("unix:") {
        return url.to_string();
    }
    let rest = url.split("://").nth(1).unwrap_or(url);
    rest.split('/').next().unwrap_or(rest).to_string()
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
        }
    }

    /// Puertos públicos actuales (HTTP, HTTPS).
    pub fn public_ports(&self) -> (u16, u16) {
        (
            self.hosts_port.load(Ordering::Relaxed),
            self.https_port.load(Ordering::Relaxed),
        )
    }

    /// Cambia los puertos públicos; el llamador debe reaplicar la configuración.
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

    /// Mapa `geo` con las IPs baneadas. Vive junto a `nginx.conf` y se regenera en lote.
    pub fn bans_map_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("bans.map"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/bans.map"))
    }

    /// IPs con entrada propia en el mapa (las cabeceras y líneas vacías no cuentan).
    fn bans_map_count(&self) -> usize {
        std::fs::read_to_string(self.bans_map_path())
            .map(|text| {
                text.lines()
                    .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
                    .count()
            })
            .unwrap_or(0)
    }

    /// El `include` del mapa falla si el fichero no existe: se crea vacío antes del primer test.
    fn ensure_bans_map(&self) {
        let path = self.bans_map_path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        if !path.exists() {
            let _ = std::fs::write(&path, bans_map_text(&[]));
        }
    }

    fn pid_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/nginx.pid"))
    }

    /// Renderiza la configuracion completa y anota donde cae el snippet de cada host.
    fn render(&self, hosts: &[Host]) -> (String, Vec<Span>) {
        self.render_with(hosts, None, &[])
    }

    /// Carpeta de los `htpasswd` que nginx lee para `auth_basic`.
    /// `logs/` de la raíz de datos: ahí van los access_log y el error_log.
    pub fn log_dir(&self) -> PathBuf {
        self.data_dir.join("logs")
    }

    /// `nginx/tmp/`: los temp_path de nginx. Tienen que existir antes de `nginx -t`.
    fn tmp_dir(&self) -> PathBuf {
        self.data_dir.join("nginx").join("tmp")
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
    ) -> (String, Vec<Span>) {
        let socket = self.socket.display().to_string();
        let pid = self
            .conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid").display().to_string())
            .unwrap_or_else(|| "/data/nginx/nginx.pid".to_string());

        // gRPC necesita h2c; con nginx >= 1.25.1 `http2 on` convive con HTTP/1.1 en el listener.
        let grpc_any = hosts
            .iter()
            .any(|host| host.enabled && host.response == ResponseMode::Proxy && host.grpc);
        let mut lines: Vec<String> = Vec::new();
        macro_rules! line {
            ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
        }

        line!("# generado por guaita — no editar a mano");
        line!("worker_processes 1;");
        line!(
            "error_log {} warn;",
            self.log_dir().join("nginx-error.log").display()
        );
        line!("pid {pid};");
        line!("");
        line!("events {{ worker_connections 1024; }}");
        line!("");
        line!("http {{");
        line!("    include /etc/nginx/mime.types;");
        line!("    default_type application/octet-stream;");
        line!(
            "    access_log {};",
            self.log_dir().join("nginx-access.log").display()
        );
        line!("    server_tokens off;");
        if grpc_any {
            line!("    http2 on;");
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
            // OCSP stapling necesita resolver: nginx consulta el OCSP del emisor.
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
        line!("    map $http_upgrade $connection_upgrade {{");
        line!("        default upgrade;");
        line!("        ''      close;");
        line!("    }}");
        line!("");
        // Blocklist del borde: el core también responde 403, esto corta antes de llegar a él.
        line!("    # bans activos — se regenera en lote y se recarga con debounce");
        line!("    geo $guaita_blocked {{");
        line!("        default 0;");
        line!("        include {};", self.bans_map_path().display());
        line!("    }}");
        line!("");

        // Panel + API: siempre presente, es la via de administracion.
        line!("    # panel + API (siempre)");
        line!("    server {{");
        line!("        listen {} default_server;", self.admin_port);
        line!("        server_name _;");
        line!("");
        line!("        location /admin/api/ {{");
        line!(
            "            proxy_pass http://127.0.0.1:{}/api/;",
            self.api_port
        );
        line!("            proxy_http_version 1.1;");
        line!("            proxy_set_header Host              $host;");
        line!("            proxy_set_header X-Real-IP         $remote_addr;");
        line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
        line!("            proxy_set_header X-Forwarded-Proto $scheme;");
        // SSE (flujos en vivo): sin buffer y sin cortar la conexión a los 60 s.
        line!("            proxy_buffering off;");
        line!("            proxy_read_timeout 1h;");
        line!("        }}");
        line!("");
        match &self.panel_dir {
            // Producción: el panel es estático y sale del disco, sin Node detrás.
            Some(dir) => {
                line!("        location = /admin {{ return 301 /admin/; }}");
                line!("        location /admin/ {{");
                line!("            alias {}/;", dir.display());
                line!("            index index.html;");
                // SPA con rutas del navegador: lo que no es fichero cae en el index.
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
        // El `default_server` es el host marcado como default; si aún no hay ninguno
        // (config antigua), el primero mantiene el comportamiento anterior.
        let default_id = enabled
            .iter()
            .find(|h| h.is_default_host())
            .or_else(|| enabled.first())
            .map(|h| h.id.clone());

        // Varios destinos e inspección apagada: reparte nginx con su bloque `upstream`.
        // Con la inspección encendida el cliente es el core y el reparto lo hace él.
        for host in enabled.iter().filter(|h| h.balanced() && !h.inspect) {
            let targets = host.targets();
            line!(
                "    # upstream de {} — {} destinos",
                host.hostname,
                targets.len()
            );
            line!("    upstream {} {{", host.pool_name());
            match host.balance {
                crate::hosts::Balance::LeastConn => line!("        least_conn;"),
                crate::hosts::Balance::IpHash => line!("        ip_hash;"),
                crate::hosts::Balance::RoundRobin => {}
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
            line!("    }}");
            line!("");
        }

        for host in &enabled {
            let mut names = vec![host.hostname.clone()];
            names.extend(host.aliases.iter().cloned());
            let names_line = names.join(" ");
            let is_default_listen = default_id.as_deref() == Some(host.id.as_str());
            let host_access = access.map(|store| store.resolve(host)).unwrap_or_default();
            let only_https = host.tls && host.force_https;
            let hosts_port = self.hosts_port.load(Ordering::Relaxed);
            let https_port = self.https_port.load(Ordering::Relaxed);

            // Solo HTTPS: el puerto de hosts queda para el reto ACME y para el 301.
            if only_https {
                line!("    # host {} — {} (solo HTTPS)", host.id, host.hostname);
                line!("    server {{");
                if is_default_listen {
                    line!("        listen {hosts_port} default_server;");
                } else {
                    line!("        listen {hosts_port};");
                }
                line!("        server_name {names_line};");
                line!("");
                line!("        # el reto http-01 se valida aquí, antes del salto");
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
                // Un host forzado a HTTPS ya no atiende en claro: el bloque de arriba redirige.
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
            if host.tls {
                let cert = self.certs_dir.join(&host.id).join("fullchain.pem");
                let key = self.certs_dir.join(&host.id).join("privkey.pem");
                line!("        ssl_certificate     {};", cert.display());
                line!("        ssl_certificate_key {};", key.display());
                if host.hsts {
                    line!(
                        "        add_header Strict-Transport-Security \"max-age=31536000\" always;"
                    );
                }
                if host.ocsp {
                    line!("        ssl_stapling on;");
                    line!("        ssl_stapling_verify on;");
                    line!("        ssl_trusted_certificate {};", cert.display());
                }
            }

            line!("        if ($guaita_blocked) {{ return 403; }}");
            // `satisfy any`: una IP permitida pasa sin contraseña; el resto, con ella.
            if !host_access.allow.is_empty() && host_access.needs_auth() {
                line!("        satisfy any;");
            }
            // Reglas de IP de las listas de acceso: lo permitido primero, luego el resto fuera.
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
            line!("        # reto ACME (http-01): sale del disco, nunca del upstream");
            line!("        location ^~ /.well-known/acme-challenge/ {{");
            if !host_access.is_empty() {
                // Let's Encrypt no sabe autenticarse: el reto queda fuera de auth e IPs.
                line!("            auth_basic off;");
                line!("            allow all;");
            }
            line!("            root {};", self.acme_root.display());
            line!("            default_type text/plain;");
            line!("            try_files $uri =404;");
            line!("            access_log off;");
            line!("        }}");
            line!("");
            // Ubicaciones propias: van antes del `location /` y no pasan por el core.
            for location in &host.locations {
                let path = location.path.trim();
                if path.starts_with("= ") {
                    line!("        location {path} {{");
                } else {
                    line!("        location ^~ {path} {{");
                }
                let target = location.upstream.trim();
                if target.starts_with("unix:") {
                    line!("            proxy_pass http://{target}:/;");
                } else {
                    line!("            proxy_pass {target};");
                }
                line!("            proxy_http_version 1.1;");
                line!("            proxy_set_header Host              $host;");
                line!("            proxy_set_header X-Real-IP         $remote_addr;");
                line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_set_header Upgrade           $http_upgrade;");
                line!("            proxy_set_header Connection        $connection_upgrade;");
                line!("            proxy_buffering off;");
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
                            // grpc_pass no admite el esquema http://; el resto de destinos valen tal cual.
                            let target = host
                                .upstream
                                .strip_prefix("http://")
                                .map(|rest| format!("grpc://{rest}"))
                                .unwrap_or_else(|| host.upstream.clone());
                            line!("            grpc_pass {target};");
                        }
                        line!("            grpc_read_timeout 3600s;");
                        line!("            grpc_send_timeout 3600s;");
                    } else if host.inspect {
                        line!("            proxy_pass http://unix:{socket}:/;");
                        line!("            proxy_http_version 1.1;");
                        line!("            proxy_set_header Host              $host;");
                        line!(
                            "            proxy_set_header X-Host-Id         {};",
                            host.id
                        );
                        line!("            proxy_set_header X-Real-IP         $remote_addr;");
                        line!(
                            "            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;"
                        );
                        line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                        line!("            proxy_set_header Upgrade           $http_upgrade;");
                        line!(
                            "            proxy_set_header Connection        $connection_upgrade;"
                        );
                        line!("            proxy_buffering off;");
                    } else {
                        let pass = if host.balanced() {
                            format!("http://{}", host.pool_name())
                        } else {
                            host.upstream.clone()
                        };
                        line!("            proxy_pass {pass};");
                        line!("            proxy_http_version 1.1;");
                        line!("            proxy_set_header Host              $host;");
                        line!("            proxy_set_header X-Real-IP         $remote_addr;");
                        line!(
                            "            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;"
                        );
                        line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                        line!("            proxy_set_header Upgrade           $http_upgrade;");
                        line!(
                            "            proxy_set_header Connection        $connection_upgrade;"
                        );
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
                        // Una línea física por elemento para que el mapeo de errores del
                        // snippet siga apuntando a la línea correcta.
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

        // ── capa 4: TCP/UDP. Comparte `nginx -t` y recarga con los vhosts.
        let live: Vec<&crate::streams::StreamProxy> =
            streams.iter().filter(|item| item.enabled).collect();
        if !live.is_empty() {
            line!("# proxies de capa 4 (TCP/UDP): no pasan por el core");
            line!("stream {{");
            // El `combined` de http no existe aquí: el log de stream necesita su formato.
            line!(
                "    log_format guaita_stream '$remote_addr [$time_local] $protocol $status $bytes_sent/$bytes_received $session_time';"
            );
            line!(
                "    access_log {} guaita_stream;",
                self.log_dir().join("stream-access.log").display()
            );
            for item in &live {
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
                if item.targets.len() > 1 {
                    line!("        proxy_pass guaita_stream_{};", item.id);
                } else if let Some(target) = item.targets.first() {
                    line!("        proxy_pass {target};");
                }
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

    /// Valida y aplica. Devuelve el estado nuevo o el error de `nginx -t` (ya mapeado al snippet).
    pub fn apply(&self, hosts: &[Host]) -> Result<State, String> {
        self.apply_with(hosts, None, &[])
    }

    /// Igual que [`Self::apply`], resolviendo las listas de acceso del host. Los `htpasswd` ya
    /// tienen que estar escritos: el llamador los sincroniza antes (ver `App::apply`).
    pub fn apply_with(
        &self,
        hosts: &[Host],
        access: Option<&crate::access::AccessStore>,
        streams: &[crate::streams::StreamProxy],
    ) -> Result<State, String> {
        self.ensure_bans_map();
        let (rendered, spans) = self.render_with(hosts, access, streams);
        // Cada host activo puede generar dos bloques (HTTP que redirige + HTTPS).
        let expected = 1 + hosts
            .iter()
            .filter(|host| host.enabled)
            .map(|host| 1 + usize::from(host.tls && host.force_https))
            .sum::<usize>();
        // Solo los bloques que genera el render en `http{}`, no un `server {` del HTML propio
        // ni los de `stream{}` (esos van con otra sangría y otro conteo).
        let http_part = rendered.split("\nstream {").next().unwrap_or(&rendered);
        let blocks = http_part
            .lines()
            .filter(|line| *line == "    server {")
            .count();
        if blocks != expected {
            let msg = format!(
                "conteo de server{{}} inesperado: {blocks} para {expected} bloques previstos"
            );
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
            state.last_error = reload.err();
            state.server_blocks = blocks;
            state.last_applied_ms = Some(now_ms());
            state.conf_path = self.conf_path.display().to_string();
            state.banned_ips = self.bans_map_count();
            state.host_errors.clear();
        }
        // `status()` rellena version y running, que no viven en el estado guardado.
        Ok(self.status())
    }

    /// Escribe el mapa de bans y recarga, con el mismo pipeline que la config: `.tmp` ->
    /// `nginx -t` sobre la config viva -> `rename` -> reload. Sin cambios no toca nada.
    pub fn apply_bans(&self, ips: &[String]) -> Result<Option<State>, String> {
        self.ensure_bans_map();
        let path = self.bans_map_path();
        let content = bans_map_text(ips);
        if std::fs::read_to_string(&path).unwrap_or_default() == content {
            self.state.lock().unwrap().banned_ips = ips.len();
            return Ok(None);
        }
        let tmp = path.with_extension("map.tmp");
        std::fs::write(&tmp, &content).map_err(|err| err.to_string())?;
        if let Err(stderr) = run_nginx_t(&self.conf_path) {
            std::fs::remove_file(&tmp).ok();
            let message = summarize_stderr(&stderr);
            self.set_error(&message, None);
            return Err(message);
        }
        std::fs::rename(&tmp, &path).map_err(|err| err.to_string())?;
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

    /// Config completa renderizada para los hosts indicados, sin validar ni instalar.
    pub fn render_config(&self, hosts: &[Host]) -> String {
        self.render(hosts).0
    }

    /// Pasa `nginx -t` a cada vhost **por separado** con el binario indicado, sin tocar la
    /// config activa. Devuelve solo los que fallan.
    pub fn preflight(&self, hosts: &[Host], binary: &str) -> Vec<PreflightFailure> {
        let dir = self
            .conf_path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        std::fs::create_dir_all(&dir).ok();
        let mut failures = Vec::new();
        for host in hosts.iter().filter(|host| host.enabled) {
            let (rendered, _) = self.render(std::slice::from_ref(host));
            let file = dir.join(format!(".preflight-{}.conf", host.id));
            if std::fs::write(&file, rendered).is_err() {
                failures.push(PreflightFailure {
                    host_id: host.id.clone(),
                    hostname: host.hostname.clone(),
                    error: "no se pudo escribir el fichero de prueba".to_string(),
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

    fn reload_running(&self) -> Result<(), String> {
        let pid = std::fs::read_to_string(self.pid_path()).unwrap_or_default();
        if pid.trim().is_empty() {
            return Ok(());
        }
        run_nginx(&["-s", "reload", "-c"], &self.conf_path)
    }

    fn set_error(&self, message: &str, host: Option<(String, String)>) {
        let mut state = self.state.lock().unwrap();
        state.last_error = Some(message.trim().to_string());
        if let Some((id, detail)) = host {
            state.host_errors.insert(id, detail.trim().to_string());
        }
    }
}

/// Literal seguro dentro de una cadena nginx entre comillas simples. nginx no admite
/// escapar `$` con barra, así que en HTML se codifica como entidad y en URLs como `%24`.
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

/// Contenido del mapa `geo`. Una IP por línea y siempre validada: una entrada con espacios o
/// saltos de línea rompería la sintaxis de nginx (y sería inyección de configuración).
fn bans_map_text(ips: &[String]) -> String {
    let mut list: Vec<&str> = ips
        .iter()
        .map(|ip| ip.trim())
        .filter(|ip| ip.parse::<std::net::IpAddr>().is_ok())
        .collect();
    list.sort_unstable();
    list.dedup();
    let mut out = String::from("# generado por guaita — IPs bloqueadas (recarga en lote)\n");
    for ip in list {
        out.push_str(ip);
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

/// Traduce la salida de `nginx -t` a un mensaje util: si la linea del error cae dentro del
/// snippet de un host, se cita esa linea del snippet y el host, no el fichero generado.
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
                "snippet de {} (linea {snippet_line}): {}",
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
        messages.push("nginx -t fallo sin salida".to_string());
    }
    (messages.join(" | "), culprit)
}

/// Deja `[emerg] unknown directive "x"` a partir de una linea como
/// `2026/11/25 16:38:46 [emerg] 649#649: unknown directive "x" in /ruta:12`.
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

/// Ultimo `:<numero>` de la linea (el formato de nginx es `... in /ruta/fichero:42`).
fn line_number(text: &str) -> Option<usize> {
    let index = text.rfind(':')?;
    text[index + 1..].trim().parse().ok()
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
        .map_err(|e| format!("no se pudo ejecutar {binary}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    Err(String::from_utf8_lossy(&out.stderr).to_string())
}

/// Une las lineas utiles del stderr de `nginx -t` en un solo mensaje.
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
        messages.push("nginx -t fallo sin salida".to_string());
    }
    messages.join(" | ")
}

fn run_nginx(args: &[&str], conf: &Path) -> Result<(), String> {
    let out = Command::new("nginx")
        .args(args)
        .arg(conf)
        .output()
        .map_err(|e| format!("no se pudo ejecutar nginx: {e}"))?;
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
    fn el_render_bloquea_las_ips_baneadas_antes_del_upstream() {
        let text = config().render_config(&[host("web", "web.local", "")]);
        // El mapa vive en `http{}` y se incluye con ruta absoluta.
        assert!(text.contains("geo $guaita_blocked {"), "{text}");
        assert!(text.contains("/tmp/guaita-test/bans.map"), "{text}");
        // El `if` solo con `return`, que es el uso seguro en nginx.
        assert!(
            text.contains("if ($guaita_blocked) { return 403; }"),
            "{text}"
        );
        // El panel no se bloquea a sí mismo.
        let panel_at = text.find("location /admin/api/").expect("panel");
        let ban_at = text.find("if ($guaita_blocked)").expect("ban");
        assert!(
            ban_at > panel_at,
            "el if debe caer en los vhosts, no en el panel"
        );
    }

    #[test]
    fn forzar_https_redirige_y_deja_un_solo_listener_en_claro() {
        let mut web = host("web", "web.local", "");
        web.tls = true;
        web.force_https = true;
        web.hsts = true;
        let text = config().render_config(&[web]);
        assert!(
            text.contains("return 301 https://$host$request_uri;"),
            "{text}"
        );
        // Un bloque HTTP que redirige y otro HTTPS con la app: el 8091 aparece una sola vez.
        assert_eq!(text.matches("listen 8091").count(), 1, "{text}");
        assert_eq!(text.matches("listen 8443 ssl").count(), 1, "{text}");
        assert_eq!(text.matches("    server {").count(), 3, "{text}");
        assert!(
            text.contains("add_header Strict-Transport-Security \"max-age=31536000\" always;"),
            "{text}"
        );
        // El reto ACME sigue saliendo por HTTP antes del salto.
        let redirect = text.find("return 301 https://$host$request_uri;").unwrap();
        let challenge = text.find("/.well-known/acme-challenge/").unwrap();
        assert!(challenge < redirect, "el reto va antes del 301");
    }

    #[test]
    fn ocsp_anade_stapling_y_resolver() {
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

        // Sin OCSP no se mete resolver: no hace falta DNS.
        let plain = host("web", "web.local", "");
        assert!(
            !config()
                .render_config(&[plain])
                .contains("resolver 1.1.1.1")
        );
    }

    #[test]
    fn la_lista_de_acceso_pone_auth_basic_y_reglas_de_ip() {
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
        let text = config().render_with(&[web], Some(&store), &[]).0;
        assert!(text.contains("auth_basic \"guaita\";"), "{text}");
        assert!(
            text.contains("auth_basic_user_file /tmp/guaita-test/access/web.htpasswd;"),
            "{text}"
        );
        assert!(text.contains("allow 10.0.0.0/8;"), "{text}");
        assert!(text.contains("deny 203.0.113.7;"), "{text}");
        assert!(text.contains("deny all;"), "{text}");
        // Con IPs permitidas y usuarios, la IP permitida no necesita contraseña.
        assert!(text.contains("satisfy any;"), "{text}");
        // Let's Encrypt no puede autenticarse: el reto queda fuera.
        assert!(text.contains("auth_basic off;"), "{text}");
        assert!(text.contains("allow all;"), "{text}");
    }

    #[test]
    fn las_ubicaciones_propias_van_antes_del_location_raiz() {
        let mut web = host("web", "web.local", "");
        web.locations = vec![
            crate::hosts::Location {
                path: "/api".into(),
                upstream: "http://10.0.0.5:8080".into(),
            },
            crate::hosts::Location {
                path: "= /salud".into(),
                upstream: "unix:/run/salud.sock".into(),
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
        assert!(custom < root, "las propias van antes de location /");
    }

    #[test]
    fn los_proxies_de_capa_4_van_en_su_bloque_stream() {
        let streams = vec![
            crate::streams::StreamProxy {
                id: "pg".into(),
                name: "Postgres".into(),
                listen_port: 5432,
                protocol: crate::streams::StreamProtocol::Tcp,
                targets: vec!["10.0.0.5:5432".into(), "10.0.0.6:5432".into()],
                balance: crate::streams::StreamBalance::LeastConn,
                proxy_protocol: false,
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
                enabled: false,
                created_at_ms: 0,
            },
        ];
        let text = config()
            .render_with(&[host("web", "web.local", "")], None, &streams)
            .0;
        assert!(text.contains("\nstream {"), "{text}");
        // Ni una ruta fija fuera de la raíz de datos: el render tiene que validar en cualquier
        // máquina, no solo donde existe /data (fue el fallo del primer CI).
        assert!(!text.contains("/data/"), "ruta fija en el render:\n{text}");
        assert!(text.contains("upstream guaita_stream_pg {"), "{text}");
        assert!(text.contains("least_conn;"), "{text}");
        assert!(text.contains("proxy_pass guaita_stream_pg;"), "{text}");
        assert!(text.contains("listen 5353 udp;"), "{text}");
        assert!(text.contains("proxy_protocol on;"), "{text}");
        // Un destino suelto va directo, sin upstream.
        assert!(text.contains("proxy_pass 10.0.0.7:53;"), "{text}");
        // Lo desactivado no se sirve.
        assert!(!text.contains("6379"), "{text}");
        // El bloque http queda por delante y además el archivo sigue teniendo un solo http{}.
        assert_eq!(text.matches("\nstream {").count(), 1);
    }

    #[test]
    fn con_panel_estatico_nginx_lo_sirve_del_disco() {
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
            "{text}"
        );
        assert!(
            text.contains("location = /admin { return 301 /admin/; }"),
            "{text}"
        );
    }

    #[test]
    fn el_mapa_de_bans_valida_y_deduplica() {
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
        // Una entrada con sintaxis nginx no puede colarse en el mapa.
        assert!(!text.contains("return 200"), "{text}");
    }

    #[test]
    fn sin_cambios_en_el_mapa_no_se_recarga() {
        let dir = tempfile::tempdir().expect("temporal");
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
        .expect("mapa");
        // Mismo conjunto (y en otro orden): no hay nada que aplicar ni nginx que invocar.
        assert!(
            nginx
                .apply_bans(&["1.2.3.4".to_string()])
                .expect("sin cambios")
                .is_none()
        );
    }

    #[test]
    fn varios_destinos_sin_inspeccion_van_a_un_bloque_upstream() {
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
    fn con_inspeccion_el_reparto_es_del_core_y_nginx_no_declara_upstream() {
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
    fn un_host_con_tls_escucha_en_https_y_usa_su_certificado() {
        let mut secure = host("a", "a.local", "");
        secure.tls = true;
        let (text, _) = config().render(&[secure]);
        assert!(text.contains("listen 8443 ssl"), "{text}");
        assert!(text.contains("ssl_certificate     /tmp/guaita-test/certs/a/fullchain.pem;"));
        assert!(text.contains("ssl_certificate_key /tmp/guaita-test/certs/a/privkey.pem;"));
        assert!(text.contains("ssl_protocols TLSv1.2 TLSv1.3;"));
        // Sin TLS no aparece nada de ssl.
        let (plain, _) = config().render(&[host("b", "b.local", "")]);
        assert!(!plain.contains("ssl_certificate"));
    }

    #[test]
    fn un_bloque_por_host_mas_el_panel() {
        let (text, spans) = config().render(&[host("a", "a.local", ""), host("b", "b.local", "")]);
        assert_eq!(text.matches("server {").count(), 3);
        assert!(spans.is_empty());
        assert!(text.contains("X-Host-Id         a;"));
    }

    #[test]
    fn el_snippet_queda_dentro_del_bloque_y_se_mapea() {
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
        assert!(
            message.contains("snippet de a.local (linea 2)"),
            "{message}"
        );
        assert_eq!(culprit.unwrap().0, "a");
    }

    #[test]
    fn un_host_grpc_abre_http2_y_usa_grpc_pass() {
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
    fn un_host_grpc_sin_inspeccion_va_directo_al_upstream() {
        let mut grpc = host("a", "grpc.local", "");
        grpc.grpc = true;
        grpc.inspect = false;
        grpc.upstream = "http://127.0.0.1:50051".to_string();
        let (text, _) = config().render(&[grpc]);
        assert!(text.contains("grpc_pass grpc://127.0.0.1:50051;"), "{text}");
        assert!(!text.contains("grpc_pass unix:"), "{text}");
    }

    #[test]
    fn sin_grpc_no_se_activa_http2() {
        let (text, _) = config().render(&[host("a", "a.local", "")]);
        assert!(text.contains("listen 8091 default_server;"));
        assert!(!text.contains("http2"));
    }

    #[test]
    fn sin_snippet_el_error_se_deja_tal_cual() {
        let (_text, spans) = config().render(&[host("a", "a.local", "")]);
        let stderr = "nginx: [emerg] unknown directive \"foo\" in /tmp/x.conf:10";
        let (message, culprit) = map_error(stderr, &spans);
        assert!(message.contains("unknown directive"), "{message}");
        assert!(culprit.is_none());
    }

    #[test]
    fn el_host_default_es_el_unico_default_server() {
        let mut def = host("default", "_", "");
        def.is_default = true;
        def.response = ResponseMode::NotFound;
        def.upstream.clear();
        let app = host("app", "app.local", "");
        let (text, _) = config().render(&[def, app]);
        // Panel (8090) + host default (8091); el host normal no lo repite.
        assert_eq!(text.matches("default_server;").count(), 2, "{text}");
        assert!(text.contains("listen 8091 default_server;"), "{text}");
        assert!(text.contains("listen 8091;\n"), "{text}");
    }

    #[test]
    fn los_modos_sin_proxy_responden_sin_upstream() {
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
    fn los_puertos_publicos_se_cambian_en_caliente() {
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
}
