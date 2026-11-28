// SPDX-License-Identifier: GPL-3.0-only
//! Servidor del core: API de administración (TCP loopback) y plano de datos (socket Unix).
//!
//! Orden en el arranque: cargar hosts -> renderizar y validar `/data/nginx/nginx.conf` ->
//! escuchar. El plano de datos acepta HTTP/1.1 y HTTP/2 con conocimiento previo (h2c), porque
//! nginx le habla con `proxy_pass` o con `grpc_pass` según el host.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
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

type Resp = Response<BoxBody<Bytes, Infallible>>;

/// Configuración de arranque; el binario la rellena desde el entorno y las pruebas desde código.
#[derive(Debug, Clone)]
pub struct Config {
    pub api_addr: String,
    pub sock_path: PathBuf,
    pub admin_port: u16,
    pub hosts_port: u16,
    pub panel_port: u16,
    /// Panel estático ya generado (`nuxt generate`). Si viene, nginx lo sirve del disco.
    pub panel_dir: Option<PathBuf>,
    /// Raíz del estado (`/data`): logs y temporales de nginx salen de aquí.
    pub data_dir: PathBuf,
    pub hosts_path: PathBuf,
    pub conf_path: PathBuf,
    pub auth_path: PathBuf,
    pub network_path: PathBuf,
    pub rules_path: PathBuf,
    pub bans_path: PathBuf,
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
    /// Puertos públicos de los vhosts: se pueden cambiar en caliente desde Networking.
    hosts_port: AtomicU16,
    https_port: AtomicU16,
    /// Valores iniciales del entorno, usados cuando la preferencia guardada es 0.
    default_hosts_port: u16,
    default_https_port: u16,
    /// Para validar que un puerto público no choca con la administración.
    api_port: u16,
    panel_port: u16,
    hosts: HostStore,
    nginx: Arc<NginxConfig>,
    flows: Arc<FlowStore>,
    auth: Arc<Auth>,
    history: Arc<History>,
    certs: Arc<CertStore>,
    network: Arc<crate::net::NetworkStore>,
    rules: Arc<crate::rules::RuleStore>,
    access: Arc<crate::access::AccessStore>,
    streams: Arc<crate::streams::StreamStore>,
    /// Último intento de emisión ACME por host, para enseñarlo en el panel.
    acme_status: Mutex<HashMap<String, AcmeStatus>>,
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
        // Los puertos públicos viven en /data/network.json; el entorno solo pone el valor
        // inicial cuando la preferencia está a 0 (instalación nueva o reseteo explícito).
        let network = crate::net::NetworkStore::load(&config.network_path);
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
            // Los hosts que ya existían adoptan las reglas de serie como vínculos explícitos.
            store.sync_hosts(&hosts.list());
            Arc::new(store)
        };
        let certs = Arc::new(CertStore::new(config.certs_dir.clone()));
        let acme = Arc::new(crate::acme::Acme::new(
            &config.acme_dir,
            config.acme_directory.clone(),
            config.acme_ca.clone(),
            Arc::clone(&certs),
        ));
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
                config.max_decode,
            )),
            auth: Arc::new(auth),
            history: Arc::new(History::new(config.history_dir.clone())),
            certs: Arc::clone(&certs),
            network: Arc::new(network),
            rules,
            access,
            streams,
            acme_status: Mutex::new(HashMap::new()),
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

    pub fn rules(&self) -> &crate::rules::RuleStore {
        &self.rules
    }

    /// Puertos públicos actuales (HTTP, HTTPS).
    pub fn public_ports(&self) -> (u16, u16) {
        (
            self.hosts_port.load(Ordering::Relaxed),
            self.https_port.load(Ordering::Relaxed),
        )
    }

    /// Cambia los puertos públicos en memoria; el llamador reaplica y persiste.
    pub fn set_public_ports(&self, hosts_port: u16, https_port: u16) {
        self.hosts_port.store(hosts_port, Ordering::Relaxed);
        self.https_port.store(https_port, Ordering::Relaxed);
        self.nginx.set_public_ports(hosts_port, https_port);
    }

    /// Reaplica la configuración con el estado actual de hosts. El binario de nginx es síncrono:
    /// se ejecuta fuera del runtime.
    pub async fn apply(&self) -> Value {
        let hosts = self.hosts.list();
        let nginx = self.nginx.clone();
        let access = Arc::clone(&self.access);
        let streams = self.streams.enabled();
        let result = tokio::task::spawn_blocking(move || {
            // Los `htpasswd` tienen que existir antes del `nginx -t`.
            access.sync(&hosts, &nginx.access_dir())?;
            nginx.apply_with(&hosts, Some(&access), &streams)
        })
        .await
        .unwrap_or_else(|err| Err(err.to_string()));
        match result {
            Ok(state) => json!({ "ok": true, "nginx": state }),
            Err(error) => json!({ "ok": false, "error": error, "nginx": self.nginx.status() }),
        }
    }
}

/// Último intento de emisión o renovación ACME de un host.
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
    /// Lo que el panel enseña del último intento ACME (si lo hubo).
    pub fn acme_status(&self, host_id: &str) -> Option<AcmeStatus> {
        self.acme_status.lock().unwrap().get(host_id).cloned()
    }

    /// Puertos que nginx ya ocupa: ningún proxy de capa 4 puede repetirlos.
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

    /// Quita un usuario o una lista borrada de los hosts que la usaban.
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

/// Campo JSON que puede ser lista de cadenas o venir ausente.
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

/// Pide el certificado ACME en segundo plano cuando el host lo tiene marcado y todavía no hay
/// uno de CA. El guardado no espera a Let's Encrypt: si el reto falla, queda el log y el
/// autofirmado, y la siguiente pasada de renovación lo reintenta.
fn schedule_acme(app: &Arc<App>, host: &crate::hosts::Host) {
    if !host.acme || !host.enabled || host.is_default {
        return;
    }
    // Un certificado de CA ya emitido no se tira: solo se renueva por caducidad.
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
                tracing::info!(host = %host.id, %detalle, "certificado ACME emitido");
                app.note_acme(&host.id, Ok(&detalle));
                let payload = app.apply().await;
                if let Some(err) = payload.get("error").and_then(|value| value.as_str()) {
                    tracing::warn!(host = %host.id, %err, "no se pudo aplicar tras ACME");
                }
            }
            Err(err) => {
                tracing::warn!(host = %host.id, error = %err, "ACME falló");
                app.note_acme(&host.id, Err(&err));
            }
        }
    });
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
        AuthError::BadRequest(msg) => {
            json_response(StatusCode::BAD_REQUEST, json!({ "error": msg }))
        }
        AuthError::Internal(msg) => {
            json_response(StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": msg }))
        }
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
                "hosts_port": app.public_ports().0,
                "https_port": app.public_ports().1,
                "capture_bytes": app.flows.capture_limit(),
                "decode_bytes": app.flows.decode_limit(),
            }),
        ),
        (&Method::GET, "/api/system/network") => json_response(StatusCode::OK, {
            let (hosts_port, https_port) = app.public_ports();
            serde_json::to_value(crate::net::snapshot(
                app.admin_port,
                hosts_port,
                https_port,
                &app.network.get(),
            ))
            .unwrap_or_default()
        }),
        (&Method::GET, "/api/system/interfaces") => json_response(
            StatusCode::OK,
            serde_json::to_value({
                let (hosts_port, https_port) = app.public_ports();
                crate::net::snapshot(app.admin_port, hosts_port, https_port, &app.network.get())
                    .interfaces
            })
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
                // 0 = volver al valor inicial del entorno; el resto, puerto real.
                let port = |key: &str, fallback: u16| -> Result<u16, String> {
                    let label = if key == "hosts_port" {
                        "el puerto HTTP"
                    } else {
                        "el puerto HTTPS"
                    };
                    match value.get(key) {
                        None | Some(Value::Null) => Ok(fallback),
                        Some(raw) => raw
                            .as_u64()
                            .filter(|n| *n <= 65535)
                            .map(|n| n as u16)
                            .ok_or_else(|| {
                                format!(
                                    "{label} debe ser 0 (usar el entorno) o un puerto entre 1 y 65535"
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
                };
                let invalid: Vec<&str> = prefs
                    .tailscale
                    .iter()
                    .filter(|ip| ip.parse::<std::net::IpAddr>().is_err())
                    .map(String::as_str)
                    .collect();
                if !invalid.is_empty() {
                    return Ok(json_response(
                        StatusCode::BAD_REQUEST,
                        json!({ "error": format!("IP invalida: {}", invalid.join(", ")) }),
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
                // Si la petición no toca los puertos, guardar otras preferencias no debe
                // fallar por un valor inicial de entorno a 0 (pruebas, instalaciones raras).
                let touches_ports =
                    value.get("hosts_port").is_some() || value.get("https_port").is_some();
                let port_error = if !touches_ports && !changed {
                    None
                } else if effective_http == 0 || effective_https == 0 {
                    Some("los puertos públicos deben estar entre 1 y 65535".to_string())
                } else if effective_http == effective_https {
                    Some("HTTP y HTTPS no pueden escuchar en el mismo puerto".to_string())
                } else if [app.admin_port, app.api_port, app.panel_port]
                    .iter()
                    .any(|port| *port != 0 && (*port == effective_http || *port == effective_https))
                {
                    Some(
                        "ese puerto ya lo usa la administración (panel o API); elige otro"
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

                // Aplicar antes de persistir: si nginx no acepta los puertos, se vuelve a los
                // anteriores y la preferencia no queda guardada.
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
                            .unwrap_or_else(|| json!("nginx no aceptó los puertos nuevos"));
                        return Ok(json_response(
                            StatusCode::CONFLICT,
                            json!({ "error": format!("no se pudieron aplicar los puertos: {detail}") }),
                        ));
                    }
                }

                match app.network.set(prefs) {
                    Ok(saved) => {
                        let (hosts_port, https_port) = app.public_ports();
                        json_response(
                            StatusCode::OK,
                            serde_json::to_value(crate::net::snapshot(
                                app.admin_port,
                                hosts_port,
                                https_port,
                                &saved,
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
        // ---- proxies de capa 4 (TCP/UDP) ----------------------------------------------------
        (&Method::GET, "/api/streams") => {
            let streams = app.streams.list();
            json_response(
                StatusCode::OK,
                json!({ "streams": streams, "count": streams.len() }),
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
                    json!({ "error": format!("proxy invalido: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::PATCH, p) if p.starts_with("/api/streams/") => {
            let id = p.trim_start_matches("/api/streams/").to_string();
            let Some(current) = app.streams.get(&id) else {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "proxy no encontrado" }),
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
                            json!({ "error": format!("cambios invalidos: {err}") }),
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
                Ok(false) => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "proxy no encontrado" }),
                ),
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        // ---- listas de acceso (basic auth e IPs) -------------------------------------------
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
                    json!({ "error": "usuario no encontrado" }),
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
                Ok(false) => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "usuario no encontrado" }),
                ),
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
                    json!({ "error": "lista no encontrada" }),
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
                Ok(false) => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "lista no encontrada" }),
                ),
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/nginx/status") => {
            let mut status = serde_json::to_value(app.nginx.status()).unwrap_or_default();
            // Puertos del borde: el panel los usa para enlazar cada host a su URL pública.
            if let Some(fields) = status.as_object_mut() {
                let (hosts_port, https_port) = app.public_ports();
                fields.insert("hosts_port".into(), json!(hosts_port));
                fields.insert("https_port".into(), json!(https_port));
            }
            json_response(StatusCode::OK, status)
        }
        (&Method::GET, "/api/hosts") => {
            let hosts = app.hosts.list();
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
                None => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
                ),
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
                    json!({ "error": "host no encontrado" }),
                ));
            };
            // Un host sin vínculos (instalación antigua) los adopta al abrir la pestaña.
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
                    json!({ "error": "host no encontrado" }),
                ));
            };
            let rule_id = tail
                .trim_start_matches("actions/")
                .trim_end_matches('/')
                .to_string();
            if app.hosts.get(id).is_none() {
                return Ok(json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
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
                        json!({ "error": format!("vínculo invalido: {err}") }),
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
                    json!({ "error": "host no encontrado" }),
                ));
            };
            let rule_id = tail.trim_start_matches("actions/").trim_end_matches('/');
            if app.rules.remove_binding(id, rule_id) {
                json_response(StatusCode::OK, json!({ "ok": true }))
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "esa regla no estaba activa en el host" }),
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
                                    app.rules.ensure_host(&saved.id);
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
                        }
                    }
                    if let Some(ocsp) = patch.ocsp {
                        host.ocsp = ocsp;
                        if ocsp {
                            host.tls = true;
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
                    json_response(StatusCode::OK, app.apply().await)
                }
                Ok(false) => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "host no encontrado" }),
                ),
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/rules") => {
            let mut payload = app.rules.overview();
            // Cuántas de las IPs baneadas ya están en el mapa `geo` de nginx.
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
                    json!({ "error": format!("regla invalida: {err}") }),
                ),
            },
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::POST, p) if p.starts_with("/api/rules/") && p.ends_with("/simulate") => {
            let id = p
                .trim_start_matches("/api/rules/")
                .trim_end_matches("/simulate")
                .trim_end_matches('/');
            let (flows, _) = app.flows.list(500, None, None);
            match app.rules.simulate(id, &flows) {
                Ok(result) => json_response(StatusCode::OK, result),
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
                        json!({ "error": format!("cambios invalidos: {err}") }),
                    ),
                },
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::DELETE, p) if p.starts_with("/api/rules/") => {
            let id = p.trim_start_matches("/api/rules/");
            match app.rules.delete(id) {
                Ok(true) => json_response(StatusCode::OK, json!({ "ok": true })),
                Ok(false) => json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "regla no encontrada" }),
                ),
                Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
            }
        }
        (&Method::GET, "/api/bans") => {
            let bans = app.rules.bans();
            json_response(StatusCode::OK, json!({ "bans": bans, "count": bans.len() }))
        }
        (&Method::POST, "/api/bans") => match body_json(req).await {
            Ok(value) => {
                let ip = value["ip"].as_str().unwrap_or_default();
                let ttl_s = value["ttl_s"].as_u64().unwrap_or(3600);
                let reason = value["reason"]
                    .as_str()
                    .unwrap_or("bloqueo manual desde el panel");
                match app.rules.ban_manual(ip, ttl_s, reason) {
                    Ok(ban) => json_response(StatusCode::CREATED, json!({ "ban": ban })),
                    Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
                }
            }
            Err(err) => json_response(StatusCode::BAD_REQUEST, json!({ "error": err })),
        },
        (&Method::DELETE, p) if p.starts_with("/api/bans/") => {
            let ip = decode_component(p.trim_start_matches("/api/bans/"));
            if app.rules.unban(&ip) {
                json_response(StatusCode::OK, json!({ "ok": true }))
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    json!({ "error": "esa IP no está baneada" }),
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
            let renewal = app.acme_status(id);
            json_response(
                StatusCode::OK,
                json!({
                    "present": info.is_some(),
                    "cert_path": app.certs.cert_path(id).display().to_string(),
                    "key_path": app.certs.key_path(id).display().to_string(),
                    "info": info,
                    "renewal": renewal,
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
                return Ok(json_response(
                    StatusCode::BAD_REQUEST,
                    json!({ "error": err }),
                ));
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

/// Decodifica `%XX` en un segmento de ruta. Una IPv6 viaja como `%3A` en la URL.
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
    let info = crate::rules::RequestInfo {
        host_id: &host.id,
        method: &method,
        path: &path,
        query: &query,
        client_ip: &ip,
        user_agent: &user_agent,
    };

    // Un ban corta antes de evaluar reglas: esa IP ya no tiene nada que hacer aquí.
    if let Some(ban) = app.rules.is_banned(&ip) {
        let body = format!("IP bloqueada hasta {} ({})", ban.until_ms, ban.rule_name);
        record_rule_flow(&app, &host, &method, &path_query, &ip, "ban", 403);
        return Ok(plain_response(StatusCode::FORBIDDEN, &body));
    }

    let decision = app.rules.check_request(&info);
    if !matches!(decision, crate::rules::Decision::Pass) {
        let status = decision.status().unwrap_or(403);
        let rule_id = decision.rule_id().unwrap_or_default().to_string();
        let upstream = format!("regla:{rule_id}");
        record_rule_flow(&app, &host, &method, &path_query, &ip, &upstream, status);
        return Ok(match decision {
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
            crate::rules::Decision::Pass => unreachable!("solo se entra si no es Pass"),
        });
    }

    // Reglas dom: se aplican al cuerpo de la respuesta del upstream, nunca en gRPC ni en HEAD
    // (ahí el cuerpo no existe y el content-length es la respuesta).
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

    // Contadores tipo fail2ban: se alimentan del status real de la respuesta.
    if let Some(ban) = app
        .rules
        .observe_response(&info, response.status().as_u16())
    {
        warn!(
            ip = %ban.ip,
            regla = %ban.rule_name,
            hasta_ms = ban.until_ms,
            "IP baneada por las reglas"
        );
    }
    Ok(response)
}

/// Deja constancia en el visor de flujos de una petición que no llegó al upstream.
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

    let (hosts_port, https_port) = app.public_ports();
    let snapshot = crate::net::snapshot(
        config.admin_port,
        hosts_port,
        https_port,
        &app.network.get(),
    );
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
    tokio::spawn(bans_loop(app.clone()));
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

/// ¿Este host pide emisión o renovación en esta pasada? Los desactivados no publican el reto
/// HTTP-01, así que pedir para ellos solo gasta cuota y ensucia el log.
fn should_renew(host: &crate::hosts::Host, not_after: Option<u64>, now: u64) -> bool {
    host.acme && host.enabled && needs_renewal(not_after, now)
}

/// Renueva cada 6 h los certificados ACME que caduquen en menos de 30 días.
///
/// La primera pasada es inmediata: los hosts con `acme: true` y sin certificado se emiten al
/// arrancar, sin esperar seis horas. Un host desactivado no publica el reto http-01, así que no
/// se reintenta. Así basta con marcar la casilla y esperar, sin que el guardado dependa de que
/// Let's Encrypt responda.
/// Vuelca los bans activos al mapa `geo` de nginx en lote: un ciclo cada 5 s, como mucho
/// 8 recargas por minuto. El core bloquea al instante; esto solo adelanta el corte al borde,
/// de modo que una IP baneada no llega ni a la conexión con el socket.
async fn bans_loop(app: Arc<App>) {
    let mut tick = tokio::time::interval(Duration::from_secs(5));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut reloads: Vec<Instant> = Vec::new();
    loop {
        tick.tick().await;
        let now = Instant::now();
        reloads.retain(|at| now.duration_since(*at) < Duration::from_secs(60));
        if reloads.len() >= 8 {
            warn!("tope de recargas de nginx por minuto: los bans esperan al siguiente ciclo");
            continue;
        }
        let ips: Vec<String> = app.rules.bans().into_iter().map(|ban| ban.ip).collect();
        let count = ips.len();
        let nginx = app.nginx.clone();
        match tokio::task::spawn_blocking(move || nginx.apply_bans(&ips)).await {
            Ok(Ok(Some(state))) => {
                reloads.push(Instant::now());
                info!(
                    generation = state.generation,
                    bans = count,
                    "bans aplicados en nginx"
                );
            }
            // Sin cambios en el mapa no hay recarga que contar.
            Ok(Ok(None)) => {}
            Ok(Err(err)) => warn!(error = %err, "no se pudieron aplicar los bans en nginx"),
            Err(err) => warn!(error = %err, "tarea de bans cancelada"),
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
                    tracing::info!(host = %host.id, %detalle, "certificado ACME renovado");
                    app.note_acme(&host.id, Ok(&detalle));
                    let payload = app.apply().await;
                    if let Some(err) = payload.get("error").and_then(|value| value.as_str()) {
                        tracing::warn!(host = %host.id, %err, "no se pudo aplicar tras ACME");
                    }
                }
                Err(err) => {
                    tracing::warn!(host = %host.id, error = %err, "ACME falló");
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
    fn el_host_desactivado_no_pide_acme() {
        // Sin vhost no hay `location` del reto: la validación fallaría en cada pasada.
        assert!(!should_renew(&host(true, false), None, 1_000_000));
        assert!(should_renew(&host(true, true), None, 1_000_000));
    }

    #[test]
    fn sin_acme_no_se_pide_nada() {
        assert!(!should_renew(&host(false, true), None, 1_000_000));
    }

    #[test]
    fn el_certificado_vigente_no_se_renueva() {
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
