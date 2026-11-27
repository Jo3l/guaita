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
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::hosts::Host;

#[derive(Debug, Clone, Default, Serialize)]
pub struct State {
    pub generation: u64,
    pub last_error: Option<String>,
    pub last_applied_ms: Option<u64>,
    pub server_blocks: usize,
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
    pub hosts_port: u16,
    pub https_port: u16,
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
            hosts_port,
            https_port,
            certs_dir,
            acme_root,
            socket,
            state: Mutex::new(State::default()),
        }
    }

    pub fn status(&self) -> State {
        let mut state = self.state.lock().unwrap().clone();
        state.version = nginx_version();
        state.conf_path = self.conf_path.display().to_string();
        state.running = self.pid_path().exists();
        state
    }

    fn pid_path(&self) -> PathBuf {
        self.conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid"))
            .unwrap_or_else(|| PathBuf::from("/data/nginx/nginx.pid"))
    }

    /// Renderiza la configuracion completa y anota donde cae el snippet de cada host.
    fn render(&self, hosts: &[Host]) -> (String, Vec<Span>) {
        let socket = self.socket.display().to_string();
        let pid = self
            .conf_path
            .parent()
            .map(|dir| dir.join("nginx.pid").display().to_string())
            .unwrap_or_else(|| "/data/nginx/nginx.pid".to_string());

        // gRPC necesita h2c; con nginx >= 1.25.1 `http2 on` convive con HTTP/1.1 en el listener.
        let grpc_any = hosts.iter().any(|host| host.enabled && host.grpc);
        let mut lines: Vec<String> = Vec::new();
        macro_rules! line {
            ($($arg:tt)*) => { lines.push(format!($($arg)*)) };
        }

        line!("# generado por guaita — no editar a mano");
        line!("worker_processes 1;");
        line!("error_log /data/logs/nginx-error.log warn;");
        line!("pid {pid};");
        line!("");
        line!("events {{ worker_connections 1024; }}");
        line!("");
        line!("http {{");
        line!("    include /etc/nginx/mime.types;");
        line!("    default_type application/octet-stream;");
        line!("    access_log /data/logs/nginx-access.log;");
        line!("    server_tokens off;");
        if grpc_any {
            line!("    http2 on;");
        }
        if hosts.iter().any(|host| host.enabled && host.tls) {
            line!("    ssl_protocols TLSv1.2 TLSv1.3;");
            line!("    ssl_session_cache shared:SSL:10m;");
            line!("    ssl_session_timeout 10m;");
        }
        line!("    sendfile on;");
        line!("    client_body_temp_path /data/nginx/tmp/client_body;");
        line!("    proxy_temp_path /data/nginx/tmp/proxy;");
        line!("    fastcgi_temp_path /data/nginx/tmp/fastcgi;");
        line!("    uwsgi_temp_path /data/nginx/tmp/uwsgi;");
        line!("    scgi_temp_path /data/nginx/tmp/scgi;");
        line!("");
        line!("    map $http_upgrade $connection_upgrade {{");
        line!("        default upgrade;");
        line!("        ''      close;");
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
        line!("");
        line!("        location = / {{ return 302 /admin/; }}");
        line!("    }}");
        line!("");

        let mut spans = Vec::new();
        let enabled: Vec<&Host> = hosts.iter().filter(|h| h.enabled).collect();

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

        for (index, host) in enabled.iter().enumerate() {
            let mut names = vec![host.hostname.clone()];
            names.extend(host.aliases.iter().cloned());
            let listen = if index == 0 {
                format!("        listen {} default_server;", self.hosts_port)
            } else {
                format!("        listen {};", self.hosts_port)
            };

            line!("    # host {} — {}", host.id, host.hostname);
            line!("    server {{");
            line!("{listen}");
            if host.tls {
                line!("        listen {} ssl;", self.https_port);
            }
            line!("        server_name {};", names.join(" "));
            if host.tls {
                let cert = self.certs_dir.join(&host.id).join("fullchain.pem");
                let key = self.certs_dir.join(&host.id).join("privkey.pem");
                line!("        ssl_certificate     {};", cert.display());
                line!("        ssl_certificate_key {};", key.display());
            }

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
            line!("            root {};", self.acme_root.display());
            line!("            default_type text/plain;");
            line!("            try_files $uri =404;");
            line!("            access_log off;");
            line!("        }}");
            line!("");
            line!("        location / {{");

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
                line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_set_header Upgrade           $http_upgrade;");
                line!("            proxy_set_header Connection        $connection_upgrade;");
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
                line!("            proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;");
                line!("            proxy_set_header X-Forwarded-Proto $scheme;");
                line!("            proxy_set_header Upgrade           $http_upgrade;");
                line!("            proxy_set_header Connection        $connection_upgrade;");
            }

            line!("        }}");
            line!("    }}");
            line!("");
        }

        line!("}}");
        line!("");

        (lines.join("\n"), spans)
    }

    /// Valida y aplica. Devuelve el estado nuevo o el error de `nginx -t` (ya mapeado al snippet).
    pub fn apply(&self, hosts: &[Host]) -> Result<State, String> {
        let (rendered, spans) = self.render(hosts);
        let enabled = hosts.iter().filter(|h| h.enabled).count();
        let blocks = rendered.matches("server {").count();
        if blocks != enabled + 1 {
            let msg =
                format!("conteo de server{{}} inesperado: {blocks} para {enabled} hosts activos");
            self.set_error(&msg, None);
            return Err(msg);
        }

        if let Some(dir) = self.conf_path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            for sub in ["client_body", "proxy", "fastcgi", "uwsgi", "scgi"] {
                std::fs::create_dir_all(dir.join("tmp").join(sub)).ok();
            }
            std::fs::create_dir_all("/data/logs").ok();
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
            state.host_errors.clear();
        }
        // `status()` rellena version y running, que no viven en el estado guardado.
        Ok(self.status())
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
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            enabled: true,
            snippet: snippet.to_string(),
        }
    }

    fn config() -> NginxConfig {
        NginxConfig::new(
            PathBuf::from("/tmp/guaita-test/nginx.conf"),
            PathBuf::from("/tmp/guaita-test/app.sock"),
            8090,
            3080,
            3000,
            8091,
            8443,
            PathBuf::from("/tmp/guaita-test/certs"),
            PathBuf::from("/tmp/guaita-test/acme"),
        )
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
        assert!(text.contains("listen 8443 ssl;"), "{text}");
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
        assert!(text.contains("grpc_pass unix:/tmp/guaita-test/app.sock;"), "{text}");
        assert!(text.contains("grpc_set_header X-Host-Id         a;"), "{text}");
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
}
