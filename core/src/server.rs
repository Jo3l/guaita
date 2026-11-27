// SPDX-License-Identifier: GPL-3.0-only
//! Servidor del core: API de administración (TCP loopback) y plano de datos (socket Unix).
//!
//! Orden en el arranque: cargar hosts -> renderizar y validar `/data/nginx/nginx.conf` ->
//! escuchar. El plano de datos acepta HTTP/1.1 y HTTP/2 con conocimiento previo (h2c), porque
//! nginx le habla con `proxy_pass` o con `grpc_pass` según el host.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{COOKIE, HeaderValue, SET_COOKIE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio::signal::unix::{SignalKind, signal};
use tracing::{info, warn};

use crate::auth::{self, Auth, AuthError};
use crate::certs::CertStore;
use crate::flows::{FlowEvent, FlowStore};
use crate::history::History;
use crate::mail::Mailer;
use crate::hosts::HostStore;
use crate::nginx::NginxConfig;
use crate::proxy;

type Resp = Response<BoxBody<Bytes, Infallible>>;

/// Configuración de arranque; el binario la rellena desde el entorno y las pruebas desde código.
#[derive(Debug, Clone)]
pub struct Config {
    pub api_addr: String,
    pub sock_path: PathBuf,
    pub admin_port: u16,
    pub hosts_port: u16,
    pub panel_port: u16,
    pub hosts_path: PathBuf,
    pub conf_path: PathBuf,
    pub auth_path: PathBuf,
    pub network_path: PathBuf,
    pub history_dir: PathBuf,
    pub certs_dir: PathBuf,
    /// Directorio de cuenta y retos ACME.
    pub acme_dir: PathBuf,
    /// URL del directorio ACME.
    pub acme_directory: String,
    /// Raíz de confianza extra para el cliente ACME (Pebble, CA propia).
    pub acme_ca: Option<PathBuf>,
    pub https_port: u16,
    /// Base pública para los enlaces del correo; si es `None` se usa el `Host` de la petición.
    pub public_url: Option<String>,
    pub capture: usize,
    pub max_flows: usize,
    pub max_bytes: usize,
    pub max_decode: usize,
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
    /// Puertos públicos de los vhosts: los pinta el panel en el diagrama.
    hosts_port: u16,
    https_port: u16,
    hosts: HostStore,
    nginx: Arc<NginxConfig>,
    flows: Arc<FlowStore>,
    auth: Arc<Auth>,
    history: Arc<History>,
    certs: Arc<CertStore>,
    network: Arc<crate::net::NetworkStore>,
    acme: Arc<crate::acme::Acme>,
    mail: Arc<Mailer>,
    public_url: Option<String>,
    upstream: proxy::Pool,
    balancer: Arc<crate::balance::Balancer>,
}

impl App {
    /// Construye el estado sin tocar nginx: quien arranca llama después a [`App::apply`].
    pub fn create(config: &Config) -> Arc<App> {
        let hosts = HostStore::load(&config.hosts_path);
        let auth = Auth::load(&config.auth_path);
        let nginx = Arc::new(NginxConfig::new(
            config.conf_path.clone(),
            config.sock_path.clone(),
            config.admin_port,
            config.api_port(),
            config.panel_port,
            config.hosts_port,
            config.https_port,
            config.certs_dir.clone(),
            config.acme_dir.clone(),
        ));
        let certs = Arc::new(CertStore::new(config.certs_dir.clone()));
        let acme = Arc::new(crate::acme::Acme::new(
            &config.acme_dir,
            config.acme_directory.clone(),
            config.acme_ca.clone(),
            Arc::clone(&certs),
        ));
        Arc::new(App {
            started: Instant::now(),
            admin_port: config.admin_port,
            hosts_port: config.hosts_port,
            https_port: config.https_port,
            hosts,
            nginx,
            flows: Arc::new(FlowStore::new(
                config.max_flows,
                config.max_bytes,
                config.capture,
                config.max_decode,
            )),
            auth: Arc::new(auth),
            history: Arc::new(History::new(config.history_dir.clone())),
            certs: Arc::clone(&certs),
            network: Arc::new(crate::net::NetworkStore::load(&config.network_path)),
            acme,
            mail: Arc::new(Mailer::from_env()),
            public_url: config.public_url.clone(),
            upstream: proxy::Pool::new(),
            balancer: crate::balance::Balancer::new(),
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

    /// Reaplica la configuración con el estado actual de hosts. El binario de nginx es síncrono:
    /// se ejecuta fuera del runtime.
    pub async fn apply(&self) -> Value {
        let hosts = self.hosts.list();
        let nginx = self.nginx.clone();
        let result = tokio::task::spawn_blocking(move || nginx.apply(&hosts))
            .await
            .unwrap_or_else(|err| Err(err.to_string()));
        match result {
            Ok(state) => json!({ "ok": true, "nginx": state }),
            Err(error) => json!({ "ok": false, "error": error, "nginx": self.nginx.status() }),
        }
    }
}

fn json_response(status: StatusCode, value: Value) -> Resp {
    let body = serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(body)).boxed())
        .expect("respuesta JSON")
}

/// SSE con los flujos en vivo y un ping cada 15 s para que nginx y el navegador no corten.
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
                    // El panel se quedó atrás: se reengancha sin cortar la conexión.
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
                json!({ "error": "no se pudo abrir el stream" }),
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
    serde_json::from_slice(&bytes).map_err(|e| format!("JSON invalido: {e}"))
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

fn session_cookie(token: &str) -> String {
    format!(
        "{}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        auth::SESSION_COOKIE,
        auth::SESSION_TTL_SECS
    )
}

fn clear_cookie() -> String {
    format!(
        "{}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
        auth::SESSION_COOKIE
    )
}

fn with_cookie(mut resp: Resp, cookie: String) -> Resp {
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(SET_COOKIE, value);
    }
    resp
}

/// Si el host pide TLS y no tiene certificado, genera uno autofirmado.
fn ensure_certificate(app: &App, host: &crate::hosts::Host) -> Result<(), String> {
    if !host.tls {
        return Ok(());
    }
    app.certs.ensure_self_signed(host).map(|_| ())
}

fn auth_error(err: AuthError) -> Resp {
    match err {
        AuthError::RateLimited(secs) => {
            let mut resp = json_response(
                StatusCode::TOO_MANY_REQUESTS,
                json!({
                    "error": format!("demasiados intentos; prueba de nuevo en {secs} s"),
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
        AuthError::BadRequest(msg) => json_response(StatusCode::BAD_REQUEST, json!({ "error": msg })),
        AuthError::Internal(msg) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": msg }),
        ),
    }
}

/// `nginx` o una ruta absoluta sin espacios: el preflight ejecuta el binario.
fn safe_binary(binary: &str) -> bool {
    binary == "nginx"
        || (binary.starts_with('/')
            && binary.len() <= 200
            && !binary.chars().any(|c| c.is_whitespace() || c.is_control()))
}

/// Rutas que no exigen sesión: salud y el propio flujo de acceso.
fn is_public(path: &str) -> bool {
    matches!(
        path,
        "/api/health"
            | "/api/auth/status"
            | "/api/auth/login"
            | "/api/auth/setup"
            | "/api/auth/logout"
            | "/api/auth/recover"
            | "/api/auth/reset"
    )
}

async fn handle(req: Request<Incoming>, app: Arc<App>) -> Result<Resp, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let session_token = cookie_value(req.headers(), auth::SESSION_COOKIE);
    let author = session_token.and_then(|token| app.auth.session_email(token));

    if path.starts_with("/api/")
        && !is_public(&path)
        && !app
            .auth
            .valid(cookie_value(req.headers(), auth::SESSION_COOKIE).unwrap_or(""))
    {
        return Ok(json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "no autenticado", "login": true }),
        ));
    }

    let resp = match (&method, path.as_str()) {
        (&Method::GET, "/api/auth/status") => {
            let token = cookie_value(req.headers(), auth::SESSION_COOKIE);
            json_response(StatusCode::OK, json!(app.auth.status(token)))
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
                            let mut payload = json!({ "ok": true });
                            if let Some(enrollment) = enrollment {
                                payload["totp"] = json!(enrollment);
                            }
                            with_cookie(
                                json_response(StatusCode::OK, payload),
                                session_cookie(&session),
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
            match body_json(req).await {
                Ok(value) => {
                    let email = value["email"].as_str().unwrap_or_default();
                    let password = value["password"].as_str().unwrap_or_default();
                    let code = value["code"].as_str();
                    match app.auth.login(&ip, email, password, code) {
                        Ok(session) => with_cookie(
                            json_response(StatusCode::OK, json!({ "ok": true })),
                            session_cookie(&session),
                        ),
                        Err(err) => auth_error(err),
                    }
                }
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::POST, "/api/auth/logout") => {
            if let Some(token) = cookie_value(req.headers(), auth::SESSION_COOKIE) {
                app.auth.logout(token);
            }
            with_cookie(
                json_response(StatusCode::OK, json!({ "ok": true })),
                clear_cookie(),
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
                                Err("SMTP sin configurar".to_string())
                            };
                            match sent {
                                Ok(()) => {
                                    info!("enlace de recuperación enviado por correo");
                                }
                                Err(err) => {
                                    warn!(
                                        error = %err,
                                        link = %link,
                                        "sin correo: usa este enlace de recuperación"
                                    );
                                }
                            }
                        }
                        Ok(None) => {
                            // No se revela si el correo tiene cuenta.
                            info!("petición de recuperación para un correo sin cuenta");
                        }
                        Err(err) => return Ok(auth_error(err)),
                    }
                    json_response(
                        StatusCode::OK,
                        json!({
                            "ok": true,
                            "message": "si el correo tiene cuenta, te llegará un enlace",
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
                "hosts_port": app.hosts_port,
                "https_port": app.https_port,
                "capture_bytes": app.flows.capture_limit(),
                "decode_bytes": app.flows.decode_limit(),
            }),
        ),
        (&Method::GET, "/api/system/network") => json_response(
            StatusCode::OK,
            serde_json::to_value(crate::net::snapshot(app.admin_port, &app.network.get()))
                .unwrap_or_default(),
        ),
        (&Method::GET, "/api/system/interfaces") => json_response(
            StatusCode::OK,
            serde_json::to_value(crate::net::snapshot(app.admin_port, &app.network.get()).interfaces)
                .unwrap_or_default(),
        ),
        (&Method::PUT, "/api/system/network") => match body_json(req).await {
            Ok(value) => {
                let current = app.network.get();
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
                let prefs = crate::net::NetworkPrefs {
                    disabled: list("disabled", current.disabled),
                    tailscale: list("tailscale", current.tailscale),
                };
                let invalid: Vec<&str> = prefs
                    .tailscale
                    .iter()
                    .filter(|ip| ip.parse::<std::net::IpAddr>().is_err())
                    .map(String::as_str)
                    .collect();
                if !invalid.is_empty() {
                    json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("IP invalida: {}", invalid.join(", ")) }),
                    )
                } else {
                    match app.network.set(prefs) {
                        Ok(saved) => json_response(
                            StatusCode::OK,
                            serde_json::to_value(crate::net::snapshot(
                                app.admin_port,
                                &saved,
                            ))
                            .unwrap_or_default(),
                        ),
                        Err(err) => json_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            json!({ "error": err }),
                        ),
                    }
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::GET, "/api/nginx/status") => json_response(
            StatusCode::OK,
            serde_json::to_value(app.nginx.status()).unwrap_or_default(),
        ),
        (&Method::GET, "/api/hosts") => {
            let hosts = app.hosts.list();
            json_response(
                StatusCode::OK,
                json!({ "hosts": hosts, "count": hosts.len() }),
            )
        }
        (&Method::POST, "/api/hosts") => match body_json(req).await {
            Ok(value) => match serde_json::from_value::<crate::hosts::Host>(value) {
                Ok(host) => {
                    let mut host = host;
                    host.hostname = host.hostname.trim().to_lowercase();
                    host.upstream = host.upstream.trim().to_string();
                    if let Err(err) = crate::snippet::validate(&host.snippet) {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err, "field": "snippet" }),
                        ));
                    }
                    match crate::hosts::validate(&host) {
                        Ok(()) => {
                            if let Err(err) = ensure_certificate(&app, &host) {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tls" }),
                                ));
                            }
                            match app.hosts.upsert(host) {
                            Ok(saved) => {
                                app.history.record(&saved, author.as_deref(), "create");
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
                    json!({ "error": format!("host invalido: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/hosts/") => {
            let id = p.trim_start_matches("/api/hosts/").to_string();
            let Some(current) = app.hosts.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
                ));
            };
            match body_json(req).await {
                Ok(value) => {
                    let Ok(patch) = serde_json::from_value::<crate::hosts::HostPatch>(value) else {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": "host invalido" }),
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
                    if let Some(upstream) = patch.upstream {
                        host.upstream = upstream.trim().to_string();
                    }
                    if let Some(aliases) = patch.aliases {
                        host.aliases = aliases;
                    }
                    if let Some(inspect) = patch.inspect {
                        host.inspect = inspect;
                    }
                    if let Some(grpc) = patch.grpc {
                        host.grpc = grpc;
                    }
                    if let Some(tls) = patch.tls {
                        host.tls = tls;
                    }
                    if let Some(acme) = patch.acme {
                        host.acme = acme;
                        // Un certificado sin listener TLS no sirve de nada.
                        if acme {
                            host.tls = true;
                        }
                    }
                    if let Some(enabled) = patch.enabled {
                        host.enabled = enabled;
                    }
                    if let Some(snippet) = patch.snippet {
                        host.snippet = snippet;
                    }
                    if let Err(err) = crate::snippet::validate(&host.snippet) {
                        return Ok(json_response(
                            StatusCode::BAD_REQUEST,
                            json!({ "error": err, "field": "snippet" }),
                        ));
                    }
                    match crate::hosts::validate(&host) {
                        Ok(()) => {
                            if let Err(err) = ensure_certificate(&app, &host) {
                                return Ok(json_response(
                                    StatusCode::BAD_REQUEST,
                                    json!({ "error": err, "field": "tls" }),
                                ));
                            }
                            match app.hosts.upsert(host) {
                                Ok(saved) => {
                                    app.history.record(&saved, author.as_deref(), "save");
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
            if app.hosts.delete(id) {
                app.history.purge(id);
                app.certs.remove(id);
                json_response(StatusCode::OK, app.apply().await)
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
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
            // `after` pagina hacia atrás: devuelve solo flujos con id menor.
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
                    json!({ "error": "host no encontrado" }),
                ));
            }
            let info = app.certs.info(id);
            json_response(
                StatusCode::OK,
                json!({
                    "present": info.is_some(),
                    "cert_path": app.certs.cert_path(id).display().to_string(),
                    "key_path": app.certs.key_path(id).display().to_string(),
                    "info": info,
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
                    json!({ "error": "host no encontrado" }),
                ));
            };
            let contact = session_token.and_then(|token| app.auth.session_email(token));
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
        (&Method::PUT, p) if p.starts_with("/api/hosts/") && p.ends_with("/certificate") => {
            let id = p["/api/hosts/".len()..]
                .trim_end_matches("/certificate")
                .trim_end_matches('/')
                .to_string();
            if app.hosts.get(&id).is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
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
                    json!({ "error": "version no encontrada" }),
                ),
            }
        }
        (&Method::POST, p) if p.starts_with("/api/hosts/") && p.contains("/rollback/") => {
            let rest = &p["/api/hosts/".len()..];
            let Some((id, version)) = rest.split_once("/rollback/") else {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "ruta invalida" }),
                ));
            };
            let Some(version) = version.parse::<u64>().ok() else {
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": "version invalida" }),
                ));
            };
            let Some(entry) = app.history.get(id, version) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "version no encontrada" }),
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
                return Ok(json_response(StatusCode::BAD_REQUEST, json!({ "error": err })));
            }
            match app.hosts.upsert(host) {
                Ok(saved) => {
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
                    json!({ "error": "binario no permitido" }),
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
                None => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "flujo no encontrado" }),
                ),
            }
        }
        _ => json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "not_found", "method": method.as_str(), "path": path }),
        ),
    };

    Ok(resp)
}

/// IP del cliente. nginx añade `$remote_addr` al final de `X-Forwarded-For`, así que la última
/// entrada es la única que no puede haber falsificado el cliente; la primera es entrada hostil.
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
    req: Request<Incoming>,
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
            "falta la cabecera X-Host-Id",
        ));
    }

    let Some(host) = app.hosts.get(&host_id).filter(|h| h.enabled) else {
        return Ok(proxy::json_error(
            StatusCode::BAD_GATEWAY,
            &format!("host desconocido o deshabilitado: {host_id}"),
        ));
    };

    let ip = client_ip_from(req.headers());
    Ok(proxy::forward(
        &app.upstream,
        &app.balancer,
        &host,
        req,
        app.flows.clone(),
        &ip,
    )
    .await)
}

/// Atiende una conexión del plano de datos. Acepta HTTP/1.1 y h2c (conocimiento previo): nginx
/// usa lo primero para `proxy_pass` y lo segundo para `grpc_pass`.
pub async fn serve_data_connection<S>(stream: S, app: Arc<App>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = service_fn(move |req| data_plane(req, app.clone()));
    if let Err(err) = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
        .serve_connection_with_upgrades(TokioIo::new(stream), service)
        .await
    {
        tracing::debug!(error = %err, "conexion de datos cerrada");
    }
}

/// Atiende la API de administración (TCP loopback en producción, efímero en las pruebas).
pub async fn serve_api(listener: TcpListener, app: Arc<App>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "accept en la API");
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
                tracing::debug!(error = %err, peer = %peer, "conexion de API cerrada");
            }
        });
    }
}

async fn serve_data_plane(listener: UnixListener, app: Arc<App>) {
    loop {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(err) => {
                warn!(error = %err, "accept en el plano de datos");
                continue;
            }
        };
        let app = app.clone();
        tokio::spawn(serve_data_connection(stream, app));
    }
}

/// Arranca API y plano de datos, escribe la configuración de nginx y espera una señal.
pub async fn run(config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let app = App::create(&config);
    info!(
        path = %config.hosts_path.display(),
        hosts = app.hosts.list().len(),
        "hosts cargados"
    );

    // La configuración se escribe antes de escuchar: el entrypoint arranca nginx con este fichero.
    let payload = app.apply().await;
    match payload["ok"].as_bool() {
        Some(true) => info!(
            conf = %config.conf_path.display(),
            generation = payload["nginx"]["generation"].as_u64().unwrap_or(0),
            "configuracion de nginx aplicada"
        ),
        _ => warn!(
            error = %payload["error"].as_str().unwrap_or("desconocido"),
            "no se pudo aplicar la configuracion al arrancar"
        ),
    }

    tokio::spawn(renew_loop(Arc::clone(&app)));

    let api = TcpListener::bind(&config.api_addr).await?;
    info!(addr = %config.api_addr, "API de administracion escuchando");

    if let Some(parent) = config.sock_path.parent() {
        std::fs::create_dir_all(parent).ok();
    }
    match std::fs::remove_file(&config.sock_path) {
        Ok(_) => tracing::debug!("socket previo eliminado"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => warn!(error = %err, "no se pudo eliminar el socket previo"),
    }
    let data = UnixListener::bind(&config.sock_path)?;
    // nginx corre sus workers como www-data: necesita permiso de escritura para conectar.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config.sock_path, std::fs::Permissions::from_mode(0o666))?;
    }
    info!(path = %config.sock_path.display(), "plano de datos escuchando (socket Unix)");

    let snapshot = crate::net::snapshot(config.admin_port, &app.network.get());
    match &snapshot.suggested {
        Some(suggested) => info!(
            iface = %suggested.name,
            ip = %suggested.address,
            url = %suggested.url,
            "acceso local sugerido"
        ),
        None => info!("no se detecto una IPv4 de LAN utilizable"),
    }

    tokio::spawn(serve_api(api, app.clone()));
    tokio::spawn(serve_data_plane(data, app));

    let mut term = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => info!("SIGINT, saliendo"),
        _ = term.recv() => info!("SIGTERM, saliendo"),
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
                hyper::header::HeaderName::from_bytes(name.as_bytes()).expect("nombre"),
                HeaderValue::from_str(value).expect("valor"),
            );
        }
        map
    }

    #[test]
    fn toma_la_ultima_entrada_de_xff() {
        // Un cliente puede mandar lo que quiera delante: nginx añade la IP real al final.
        let map = headers(&[("x-forwarded-for", "9.9.9.9, 8.8.8.8, 10.0.0.5")]);
        assert_eq!(client_ip_from(&map), "10.0.0.5");
    }

    #[test]
    fn ignora_entradas_vacias_de_xff() {
        let map = headers(&[("x-forwarded-for", " , 192.0.2.7 , ")]);
        assert_eq!(client_ip_from(&map), "192.0.2.7");
    }

    #[test]
    fn usa_x_real_ip_si_no_hay_xff() {
        let map = headers(&[("x-real-ip", "192.0.2.9")]);
        assert_eq!(client_ip_from(&map), "192.0.2.9");
    }

    #[test]
    fn sin_cabeceras_devuelve_vacio() {
        assert_eq!(client_ip_from(&hyper::HeaderMap::new()), "");
        assert_eq!(client_ip_from(&headers(&[("x-forwarded-for", "")])), "");
    }
}

/// Margen de renovación: 30 días antes de caducar.
pub const RENEW_BEFORE: u64 = 30 * 24 * 3600;

/// ¿Toca renovar? Sin certificado siempre; con él, cuando queda menos de [`RENEW_BEFORE`].
pub fn needs_renewal(not_after: Option<u64>, now: u64) -> bool {
    match not_after {
        Some(not_after) => not_after.saturating_sub(now) < RENEW_BEFORE,
        None => true,
    }
}

/// Renueva cada 6 h los certificados ACME que caduquen en menos de 30 días.
///
/// Los hosts con `acme: true` y sin certificado se emiten en la primera pasada; así basta con
/// marcar la casilla y esperar, sin que el guardado dependa de que Let's Encrypt responda.
pub async fn renew_loop(app: Arc<App>) {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    loop {
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        let ahora = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        for host in app.hosts.list() {
            if !host.acme {
                continue;
            }
            let caduca = app.certs.info(&host.id).map(|info| info.not_after);
            if !needs_renewal(caduca, ahora) {
                continue;
            }
            match app.acme.issue(&host, None).await {
                Ok(detalle) => {
                    tracing::info!(host = %host.id, %detalle, "certificado ACME renovado");
                    let payload = app.apply().await;
                    if let Some(err) = payload.get("error").and_then(|value| value.as_str()) {
                        tracing::warn!(host = %host.id, %err, "no se pudo aplicar tras ACME");
                    }
                }
                Err(err) => tracing::warn!(host = %host.id, error = %err, "ACME falló"),
            }
        }
    }
}

#[cfg(test)]
mod acme_renew_tests {
    use super::{needs_renewal, RENEW_BEFORE};

    #[test]
    fn sin_certificado_toca_renovar() {
        assert!(needs_renewal(None, 1_000));
    }

    #[test]
    fn caduca_pronto_toca_renovar() {
        let ahora = 1_000_000;
        assert!(needs_renewal(Some(ahora + RENEW_BEFORE - 60), ahora));
    }

    #[test]
    fn lejos_de_la_caducidad_no_toca() {
        let ahora = 1_000_000;
        assert!(!needs_renewal(Some(ahora + RENEW_BEFORE + 86_400), ahora));
    }

    #[test]
    fn ya_caducado_toca_renovar() {
        assert!(needs_renewal(Some(500), 1_000_000));
    }
}
