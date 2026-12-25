// SPDX-License-Identifier: GPL-3.0-only
//! Full data plane tests: client -> core -> test upstream.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::stream;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{CONNECTION, UPGRADE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use guaita::hosts::{BanStep, Host};
use guaita::rules::{Binding, Decision, RequestInfo};
use guaita::server::{App, Config, serve_api, serve_data_connection};

fn host(id: &str, upstream: &str, grpc: bool) -> Host {
    Host {
        id: id.to_string(),
        hostname: format!("{id}.local"),
        aliases: vec![],
        upstream: upstream.to_string(),
        upstreams: vec![],
        balance: guaita::hosts::Balance::RoundRobin,
        inspect: true,
        grpc,
        tls: false,
        acme: false,
        enabled: true,
        snippet: String::new(),
        response: guaita::hosts::ResponseMode::Proxy,
        redirect_to: String::new(),
        redirect_code: 302,
        html: String::new(),
        is_default: false,
        ..Host::default()
    }
}

/// A host whose ban ladder goes straight to the address on every strike: the tests that predate
/// the ladder assert the address-ban mechanics without walking the challenge and visitor steps.
fn ip_first(mut host: Host) -> Host {
    host.ban_steps = vec![BanStep::Ip; 3];
    host
}

/// Starts the data plane and the API on ephemeral ports.
async fn start_core(hosts: Vec<Host>) -> (SocketAddr, SocketAddr, Arc<App>, tempfile::TempDir) {
    start_core_as(hosts, None).await
}

/// Same, with the debug login bypass set to `dev_user` when provided.
async fn start_core_as(
    hosts: Vec<Host>,
    dev_user: Option<&str>,
) -> (SocketAddr, SocketAddr, Arc<App>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let hosts_path = dir.path().join("hosts.json");
    std::fs::write(
        &hosts_path,
        serde_json::to_vec(&serde_json::json!({ "hosts": hosts })).expect("json"),
    )
    .expect("hosts.json");

    // They are bound before creating the App: nginx needs the real API port (proxy_pass).
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let api_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let api = api_listener.local_addr().expect("addr api");

    let config = Config {
        api_addr: api.to_string(),
        sock_path: dir.path().join("guaita.sock"),
        admin_port: 18090,
        hosts_port: 18091,
        panel_port: 13000,
        panel_dir: None,
        data_dir: dir.path().to_path_buf(),
        hosts_path,
        conf_path: dir.path().join("nginx.conf"),
        auth_path: dir.path().join("auth.json"),
        network_path: dir.path().join("network.json"),
        tunnel_path: dir.path().join("tunnel.json"),
        logging_path: dir.path().join("logging.json"),
        rules_path: dir.path().join("rules.json"),
        bans_path: dir.path().join("bans.json"),
        history_dir: dir.path().join("history"),
        certs_dir: dir.path().join("certs"),
        acme_dir: dir.path().join("acme"),
        acme_directory: "http://127.0.0.1:14000/dir".to_string(),
        acme_ca: None,
        https_port: 8443,
        public_url: None,
        public_ip: None,
        cloudflared: "/nonexistent/cloudflared".to_string(),
        capture: 64 * 1024,
        capture_image: 256 * 1024,
        max_flows: 100,
        max_bytes: 8 * 1024 * 1024,
        max_decode: 1024 * 1024,
        dev_user: dev_user.map(str::to_string),
    };
    let app = App::create(&config);

    let data_app = app.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(serve_data_connection(stream, data_app.clone()));
        }
    });
    let api_app = app.clone();
    tokio::spawn(serve_api(api_listener, api_app));
    (addr, api, app, dir)
}

/// HTTP/1.1 upstream that counts accepted connections.
async fn upstream_h1(count: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("addr upstream");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Minimal upstream that replies with its own name: useful to see where the request went.
async fn upstream_named(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("addr upstream");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        tag.as_bytes(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Minimal HTML upstream: the body that dom rules rewrite.
async fn upstream_html() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let addr = listener.local_addr().expect("addr upstream");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|_req: Request<Incoming>| async {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .header("content-type", "text/html; charset=utf-8")
                            .body(Full::new(Bytes::from_static(
                                b"<html><body>hola</body></html>",
                            )))
                            .expect("html response"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn el_login_exige_el_correo_correcto() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    setup_session(api, "clave-de-prueba-1234").await;

    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(TokioIo::new(
        tokio::net::TcpStream::connect(api)
            .await
            .expect("api connection"),
    ))
    .await
    .expect("handshake api");
    tokio::spawn(conn);
    let payload = serde_json::json!({
        "email": "otro@ejemplo.com",
        "password": "clave-de-prueba-1234"
    })
    .to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}/api/auth/login"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("login");
    let resp = sender.send_request(req).await.expect("login response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn el_core_reparte_en_round_robin_entre_dos_destinos() {
    let a = upstream_named("a").await;
    let b = upstream_named("b").await;
    let mut balanced = host("app", &format!("http://{a}"), false);
    balanced.upstreams = vec![
        guaita::hosts::UpstreamTarget {
            url: format!("http://{a}"),
            weight: 1,
            backup: false,
        },
        guaita::hosts::UpstreamTarget {
            url: format!("http://{b}"),
            weight: 1,
            backup: false,
        },
    ];
    let (addr, _api, _app, _dir) = start_core(vec![balanced]).await;

    let stream = TcpStream::connect(addr).await.expect("front");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(conn);

    let mut bodies = Vec::new();
    for _ in 0..4 {
        let req = Request::builder()
            .uri("/x")
            .header("x-host-id", "app")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let resp = sender.send_request(req).await.expect("response");
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        bodies.push(String::from_utf8_lossy(&body).to_string());
    }
    assert_eq!(bodies, vec!["a", "b", "a", "b"]);
}

#[tokio::test]
async fn cien_peticiones_usan_una_conexion_al_upstream() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count.clone()).await;
    let (addr, _api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    let stream = TcpStream::connect(addr).await.expect("front");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(conn);

    for _ in 0..100 {
        let req = Request::builder()
            .uri("/x")
            .header("x-host-id", "app")
            .body(Full::new(Bytes::new()))
            .expect("request");
        let resp = sender.send_request(req).await.expect("response");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.expect("body").to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    // The core pool reuses the connection: the upstream only saw the initial accept.
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// h2c upstream that replies with one data frame and one trailers frame (like gRPC).
async fn upstream_grpc() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind grpc");
    let addr = listener.local_addr().expect("addr grpc");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|req: Request<Incoming>| async move {
                    let body = req.into_body().collect().await.expect("body").to_bytes();
                    assert_eq!(&body[..], b"\x00\x00\x00\x00\x00");
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert("grpc-status", hyper::header::HeaderValue::from_static("0"));
                    let frames = stream::iter(vec![
                        Ok::<_, Infallible>(Frame::data(Bytes::from_static(b"eco"))),
                        Ok(Frame::trailers(trailers)),
                    ]);
                    Ok::<_, Infallible>(Response::new(StreamBody::new(frames)))
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn grpc_llega_por_h2c_y_devuelve_trailers() {
    let upstream = upstream_grpc().await;
    let (addr, _api, _app, _dir) =
        start_core(vec![host("grpc", &format!("http://{upstream}"), true)]).await;

    let stream = TcpStream::connect(addr).await.expect("front");
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .expect("handshake h2c");
    tokio::spawn(conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/paquete.Servicio/Metodo"))
        .header("x-host-id", "grpc")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(Bytes::from_static(b"\x00\x00\x00\x00\x00")))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);

    let mut body = resp.into_body();
    let mut data = Vec::new();
    let mut trailers = None;
    while let Some(frame) = body.frame().await {
        let frame = frame.expect("frame");
        if let Some(chunk) = frame.data_ref() {
            data.extend_from_slice(chunk);
        }
        if let Some(map) = frame.trailers_ref() {
            trailers = Some(map.clone());
        }
    }
    assert_eq!(&data[..], b"eco");
    let trailers = trailers.expect("trailers");
    assert_eq!(trailers.get("grpc-status").expect("grpc-status"), "0");
}

/// HTTP/1.1 upstream that accepts the upgrade and echoes the bytes.
async fn upstream_upgrade() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upgrade");
    let addr = listener.local_addr().expect("addr upgrade");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(|mut req: Request<Incoming>| async move {
                    let upgraded = hyper::upgrade::on(&mut req);
                    tokio::spawn(async move {
                        if let Ok(upgraded) = upgraded.await {
                            let mut io = TokioIo::new(upgraded);
                            let mut buf = [0u8; 1024];
                            while let Ok(n) = io.read(&mut buf).await {
                                if n == 0 || io.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    });
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::SWITCHING_PROTOCOLS)
                            .header(CONNECTION, "upgrade")
                            .header(UPGRADE, "echo")
                            .body(Full::new(Bytes::new()))
                            .expect("101"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn el_upgrade_abre_un_tunel_bidireccional() {
    let upstream = upstream_upgrade().await;
    let (addr, _api, _app, _dir) =
        start_core(vec![host("ws", &format!("http://{upstream}"), false)]).await;

    let mut stream = TcpStream::connect(addr).await.expect("front");
    let request = "GET /socket HTTP/1.1\r\nHost: ws.local\r\nX-Host-Id: ws\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n";
    stream.write_all(request.as_bytes()).await.expect("send");

    let mut buf = [0u8; 4096];
    let mut head = Vec::new();
    loop {
        let n = stream.read(&mut buf).await.expect("read");
        assert!(n > 0, "connection closed before the 101");
        head.extend_from_slice(&buf[..n]);
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&head).to_string();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    assert!(head.to_lowercase().contains("upgrade: echo"), "{head}");

    for i in 0..10u8 {
        let message = [b'm', b's', b'g', i];
        stream.write_all(&message).await.expect("tunnel send");
        let mut echo = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo))
            .await
            .expect("tunnel timeout")
            .expect("echo");
        assert_eq!(echo, message);
    }
}

/// Creates the panel account and returns the session cookie.
async fn setup_session(api: SocketAddr, password: &str) -> String {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let payload =
        serde_json::json!({ "email": "test@ejemplo.com", "password": password }).to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}/api/auth/setup"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("setup");
    let resp = sender.send_request(req).await.expect("setup response");
    assert_eq!(resp.status(), StatusCode::OK, "setup failed");
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .expect("cookie")
        .to_string();
    cookie.split(';').next().expect("value").to_string()
}

/// Logs in an existing account and returns its session cookie.
async fn login_session(api: SocketAddr, email: &str, password: &str) -> String {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let payload = serde_json::json!({ "email": email, "password": password }).to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}/api/auth/login"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("login");
    let resp = sender.send_request(req).await.expect("login response");
    assert_eq!(resp.status(), StatusCode::OK, "login failed");
    resp.headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .expect("cookie")
        .split(';')
        .next()
        .expect("value")
        .to_string()
}

/// JSON request to the API with the session cookie.
async fn api_json(
    api: SocketAddr,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let payload = body.map(|value| value.to_string()).unwrap_or_default();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{api}{path}"));
    if !cookie.is_empty() {
        builder = builder.header("cookie", cookie);
    }
    if !payload.is_empty() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(Full::new(Bytes::from(payload)))
        .expect("request");
    let resp = sender.send_request(request).await.expect("response");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
}

/// POST that also returns what the browser needs: the body and the `Set-Cookie` value.
async fn post_json_full(
    api: SocketAddr,
    path: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}{path}"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let resp = sender.send_request(request).await.expect("response");
    let status = resp.status();
    let cookie = resp
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).to_string());
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value, cookie)
}

/// Request whose body is not JSON (the ban feed) or whose headers matter (`ETag`): returns the
/// status, the headers and the body as text.
async fn api_raw(
    api: SocketAddr,
    method: Method,
    path: &str,
    extra: Option<(&str, &str)>,
) -> (StatusCode, hyper::HeaderMap, String) {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{api}{path}"));
    if let Some((name, value)) = extra {
        builder = builder.header(name, value);
    }
    let request = builder.body(Full::new(Bytes::new())).expect("request");
    let resp = sender.send_request(request).await.expect("response");
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).to_string())
}

/// The panel links each host to its URL: the nginx status publishes the edge ports.
#[tokio::test]
async fn el_estado_de_nginx_publica_los_puertos_del_borde() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, body) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["hosts_port"], 18091);
    assert_eq!(body["https_port"], 8443);
}

/// The list carries each host's rule summary: the panel shows how a host is protected without
/// opening it, so the count has to match the bindings the host really has.
#[tokio::test]
async fn la_lista_de_hosts_lleva_el_resumen_de_sus_reglas() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let created = serde_json::json!({
        "id": "resumen",
        "hostname": "resumen.local",
        "upstream": "http://127.0.0.1:9",
        "inspect": true,
        "enabled": true,
        "snippet": ""
    });
    let (status, _) = api_json(api, Method::POST, "/api/hosts", &cookie, Some(created)).await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, actions) = api_json(
        api,
        Method::GET,
        "/api/hosts/resumen/actions",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let rules = actions["rules"].as_array().expect("rules");
    let enabled = actions["bindings"]
        .as_array()
        .expect("bindings")
        .iter()
        .filter(|binding| binding["enabled"].as_bool().unwrap_or(true))
        .filter(|binding| {
            let id = binding["rule_id"].as_str().unwrap_or("");
            rules
                .iter()
                .any(|rule| rule["id"] == id && rule["enabled"] == true)
        })
        .count();
    assert!(enabled > 0, "a new host inherits the builtin set");

    let (status, list) = api_json(api, Method::GET, "/api/hosts", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let host = list["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|host| host["id"] == "resumen")
        .expect("the new host");
    assert_eq!(
        host["ban_steps"],
        serde_json::json!(["challenge", "challenge", "ip"]),
        "the default ladder starts with the challenge"
    );
    let summary = host.get("rules").expect("the list carries the summary");
    assert_eq!(summary["active"].as_u64(), Some(enabled as u64));
    assert!(summary["dry_run"].as_u64().is_some());
    assert!(summary["ban"].as_u64().is_some());
    assert!(summary["needs_inspection"].as_u64().is_some());
}

#[tokio::test]
async fn el_historial_guarda_cada_guardado_y_permite_volver() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let created = serde_json::json!({
        "id": "nuevo",
        "hostname": "nuevo.local",
        "upstream": format!("http://{upstream}"),
        "inspect": true,
        "enabled": true,
        "snippet": ""
    });
    let (status, _) = api_json(api, Method::POST, "/api/hosts", &cookie, Some(created)).await;
    assert_eq!(status, StatusCode::CREATED);

    let patch = serde_json::json!({ "snippet": "add_header X-Test \"1\";" });
    let (status, _) = api_json(api, Method::PATCH, "/api/hosts/nuevo", &cookie, Some(patch)).await;
    assert_eq!(status, StatusCode::OK);

    let (status, history) =
        api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let entries = history["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["version"], 2);
    assert_eq!(entries[0]["action"], "save");
    assert_eq!(entries[0]["author"], "test@ejemplo.com");
    assert_eq!(entries[1]["action"], "create");

    // Version 1 has the empty snippet.
    let (status, entry) = api_json(
        api,
        Method::GET,
        "/api/hosts/nuevo/history/1",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["host"]["snippet"], "");

    // Rolling back to 1 undoes the snippet.
    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/hosts/nuevo/rollback/1",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["restored"], 1);

    let (_, hosts) = api_json(api, Method::GET, "/api/hosts", &cookie, None).await;
    let nuevo = hosts["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|host| host["id"] == "nuevo")
        .expect("new host");
    assert_eq!(nuevo["snippet"], "");

    let (_, history) = api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
    let entries = history["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["action"], "rollback");

    // A version that does not exist breaks nothing.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/hosts/nuevo/rollback/99",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Deleting the host deletes its history with it.
    let (status, _) = api_json(api, Method::DELETE, "/api/hosts/nuevo", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) =
        api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(history["entries"].as_array().expect("entries").len(), 0);
}

#[tokio::test]
async fn el_host_con_tls_recibe_certificado_autofirmado() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let created = serde_json::json!({
        "id": "seguro",
        "hostname": "seguro.local",
        "upstream": format!("http://{upstream}"),
        "inspect": true,
        "enabled": true,
        "snippet": ""
    });
    let (status, _) = api_json(api, Method::POST, "/api/hosts", &cookie, Some(created)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!dir.path().join("certs/seguro/fullchain.pem").exists());

    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/seguro",
        &cookie,
        Some(serde_json::json!({ "tls": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["host"]["tls"], true);

    let cert = dir.path().join("certs/seguro/fullchain.pem");
    let key = dir.path().join("certs/seguro/privkey.pem");
    assert!(cert.exists() && key.exists(), "missing the PEM files");
    let pem = std::fs::read_to_string(&cert).unwrap();
    assert!(pem.contains("BEGIN CERTIFICATE"));

    // The certificate info comes from the PEM itself.
    let (status, info) = api_json(
        api,
        Method::GET,
        "/api/hosts/seguro/certificate",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["present"], true);
    assert_eq!(info["info"]["subject"], "seguro.local");
    assert_eq!(info["info"]["self_signed"], true);
    let san = info["info"]["san"].as_array().expect("san");
    assert!(san.iter().any(|name| name == "seguro.local"));

    // A PEM that is not one is rejected without touching the good certificate.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/hosts/seguro/certificate",
        &cookie,
        Some(serde_json::json!({ "cert": "basura", "key": "basura" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        std::fs::read_to_string(&cert)
            .unwrap()
            .contains("BEGIN CERTIFICATE")
    );

    // Deleting the host removes the certificate.
    let (status, _) = api_json(api, Method::DELETE, "/api/hosts/seguro", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!cert.exists());
}

/// The panel creates hosts with one POST and no `id`; with TLS on, the self-signed certificate
/// used to be generated before the id existed and the API answered "invalid host id".
#[tokio::test]
async fn crear_un_host_con_tls_en_un_solo_post_genera_el_certificado() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let created = serde_json::json!({
        "hostname": "Dumont.Jo3l.com",
        "upstream": format!("http://{upstream}"),
        "response": "proxy",
        "inspect": true,
        "tls": true,
        "acme": true,
        "force_https": true,
        "enabled": true,
        "snippet": ""
    });
    let (status, payload) = api_json(api, Method::POST, "/api/hosts", &cookie, Some(created)).await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    assert_eq!(payload["host"]["id"], "dumont-jo3l-com");
    assert_eq!(payload["host"]["hostname"], "dumont.jo3l.com");
    assert!(
        dir.path()
            .join("certs/dumont-jo3l-com/fullchain.pem")
            .exists()
    );
}

#[tokio::test]
async fn los_alias_se_normalizan_y_los_peligrosos_se_rechazan() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/hosts",
        &cookie,
        Some(serde_json::json!({
            "hostname": "alias.local",
            "aliases": [" WWW.Alias.Local ", "www.alias.local", ""],
            "upstream": format!("http://{upstream}"),
            "response": "proxy",
            "inspect": false,
            "enabled": true,
            "snippet": ""
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    assert_eq!(
        payload["host"]["aliases"],
        serde_json::json!(["www.alias.local"])
    );

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/hosts",
        &cookie,
        Some(serde_json::json!({
            "hostname": "malo.local",
            "aliases": ["x.local; include /etc/passwd"],
            "upstream": format!("http://{upstream}"),
            "response": "proxy",
            "inspect": false,
            "enabled": true,
            "snippet": ""
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("alias"),
        "{payload}"
    );
}

#[tokio::test]
async fn guarda_opciones_de_upstream_cabeceras_y_prefijo() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "upstream_options": {
                "connect_timeout_ms": 2000,
                "read_timeout_ms": 9000,
                "send_timeout_ms": 3000,
                "max_body_kib": 2048,
                "verify_tls": false,
                "sni": "App.Internal",
                "retry_next": true
            },
            "headers": [
                { "name": "X-Api-Key", "value": "secret", "response": false },
                { "name": "X-Frame-Options", "value": "DENY", "response": true }
            ],
            "locations": [{
                "path": "/api",
                "upstream": "http://10.0.0.5:8080",
                "strip_prefix": true,
                "options": { "read_timeout_ms": 5000 }
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["host"]["upstream_options"]["sni"], "app.internal");
    assert_eq!(
        payload["host"]["locations"][0]["strip_prefix"],
        serde_json::json!(true)
    );
    assert_eq!(payload["host"]["headers"].as_array().map(Vec::len), Some(2));

    // A header with a line break would break the generated config: 400 before touching nginx.
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "headers": [{ "name": "X-Bad", "value": "a\nb", "response": false }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("header"),
        "{payload}"
    );
}

#[tokio::test]
async fn un_upstream_https_con_opciones_pasa_nginx_t() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "inspect": false,
            "upstream": "https://127.0.0.1:9443",
            "upstreams": [{ "url": "https://127.0.0.1:9443", "weight": 1, "backup": false }],
            "upstream_options": {
                "connect_timeout_ms": 1500,
                "read_timeout_ms": 60000,
                "send_timeout_ms": 2000,
                "max_body_kib": 10240,
                "verify_tls": true,
                "sni": "app.internal",
                "retry_next": true
            },
            "headers": [
                { "name": "X-Frame-Options", "value": "DENY", "response": true },
                { "name": "X-Api-Key", "value": "secret", "response": false }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["ok"], serde_json::json!(true), "{payload}");

    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).expect("nginx.conf");
    assert!(conf.contains("proxy_connect_timeout 1500ms;"), "{conf}");
    assert!(conf.contains("proxy_read_timeout 60000ms;"), "{conf}");
    assert!(conf.contains("proxy_ssl_verify on;"), "{conf}");
    assert!(conf.contains("proxy_ssl_name app.internal;"), "{conf}");
    assert!(conf.contains("client_max_body_size 10240k;"), "{conf}");
    assert!(
        conf.contains("proxy_set_header X-Api-Key \"secret\";"),
        "{conf}"
    );
    assert!(
        conf.contains("add_header X-Frame-Options \"DENY\" always;"),
        "{conf}"
    );
}

#[tokio::test]
async fn la_vista_de_certificados_lista_los_hosts() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(api, Method::GET, "/api/certificates", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let list = payload["certificates"].as_array().expect("certificates");
    let row = list
        .iter()
        .find(|row| row["id"] == "app")
        .unwrap_or_else(|| panic!("app is missing: {payload}"));
    assert_eq!(row["present"], serde_json::json!(false));
    assert_eq!(row["tls"], serde_json::json!(false));
}

#[tokio::test]
async fn el_historial_de_trafico_y_la_auditoria_responden() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, _) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({ "snippet": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, payload) = api_json(api, Method::GET, "/api/audit?limit=50", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let entries = payload["entries"].as_array().expect("entries");
    let saved = entries
        .iter()
        .find(|entry| entry["target"] == "/api/hosts/app")
        .unwrap_or_else(|| panic!("no audit entry for the host: {payload}"));
    assert_eq!(saved["action"], "api.change");
    assert_eq!(saved["user"], payload["entries"][0]["user"]);

    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/stats/history?hours=24",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["retain_minutes"], serde_json::json!(1440));
    assert!(payload["minutes"].is_array(), "{payload}");
}

#[tokio::test]
async fn la_vista_de_logs_devuelve_las_ultimas_lineas() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let logs = dir.path().join("logs");
    std::fs::create_dir_all(&logs).expect("logs dir");
    std::fs::write(logs.join("nginx-access.log"), "uno\ndos\ntres\n").expect("access log");

    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/logs?file=access&lines=2",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["lines"], serde_json::json!(["dos", "tres"]));
    assert_eq!(payload["total"], serde_json::json!(3));

    let (status, payload) = api_json(api, Method::GET, "/api/logs?file=nope", &cookie, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
}

#[tokio::test]
async fn un_visor_solo_lee_y_no_gestiona_cuentas() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let admin = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/users",
        &admin,
        Some(serde_json::json!({
            "email": "visor@ejemplo.com",
            "password": "visor-larga-123",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["users"].as_array().map(Vec::len), Some(2));

    let viewer = login_session(api, "visor@ejemplo.com", "visor-larga-123").await;
    let (status, _) = api_json(api, Method::GET, "/api/hosts", &viewer, None).await;
    assert_eq!(status, StatusCode::OK, "a viewer reads hosts");

    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &viewer,
        Some(serde_json::json!({ "snippet": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");

    let (status, payload) = api_json(api, Method::GET, "/api/users", &viewer, None).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{payload}");

    // The last admin cannot be demoted into thin air.
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/users/test@ejemplo.com",
        &admin,
        Some(serde_json::json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");

    let (status, _) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &admin,
        Some(serde_json::json!({ "snippet": "" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the admin still saves");
}

#[tokio::test]
async fn el_preflight_prueba_los_vhosts_sin_tocar_la_config() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (_, before) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    let generation = before["generation"].clone();

    // /bin/false simulates a binary that rejects every vhost.
    let (status, result) = api_json(
        api,
        Method::POST,
        "/api/nginx/preflight",
        &cookie,
        Some(serde_json::json!({ "binary": "/bin/false" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // The default host is created on its own and also goes through the preflight.
    assert_eq!(result["checked"], 2);
    let failures = result["failures"].as_array().expect("failures");
    assert_eq!(failures.len(), 2);
    assert!(failures.iter().any(|failure| failure["host_id"] == "app"));
    assert!(
        failures
            .iter()
            .any(|failure| failure["host_id"] == "default")
    );
    assert!(
        failures
            .iter()
            .all(|failure| !failure["error"].as_str().unwrap_or("").is_empty())
    );

    // /bin/true accepts all of them.
    let (status, result) = api_json(
        api,
        Method::POST,
        "/api/nginx/preflight",
        &cookie,
        Some(serde_json::json!({ "binary": "/bin/true" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["failures"].as_array().expect("failures").len(), 0);

    // No binaries with arguments or odd relative paths.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/nginx/preflight",
        &cookie,
        Some(serde_json::json!({ "binary": "sh -c id" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The live configuration has not been touched.
    let (_, after) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    assert_eq!(after["generation"], generation);
}

#[tokio::test]
async fn la_api_exige_sesion() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    // Without cookie: 401.
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let req = Request::builder()
        .uri(format!("http://{api}/api/hosts"))
        .body(Full::new(Bytes::new()))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // With session: 200.
    let cookie = setup_session(api, "contraseña-larga-123").await;
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let req = Request::builder()
        .uri(format!("http://{api}/api/hosts"))
        .header("cookie", cookie)
        .body(Full::new(Bytes::new()))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn el_login_rechaza_la_contrasena_mala() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    setup_session(api, "contraseña-larga-123").await;

    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let payload = serde_json::json!({
        "email": "test@ejemplo.com",
        "password": "no-es-la-buena"
    })
    .to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}/api/auth/login"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("login");
    let resp = sender.send_request(req).await.expect("login response");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// A right password that still lacks the code is a step of the sign-in, not a failure: 428 (not a
/// 401 the login-failure rule counts), no session, and nothing in the audit as a failed login.
#[tokio::test]
async fn el_segundo_factor_es_un_paso_y_no_un_login_fallido() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;

    let (status, body, session) = post_json_full(
        api,
        "/api/auth/setup",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "totp": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup: {body}");
    let session = session.expect("setup sets the session cookie");
    let secret_b32 = body["totp"]["secret"]
        .as_str()
        .expect("setup returns the enrollment secret")
        .to_string();

    // The form learns that a code is part of the sign-in before anybody types anything, so it is
    // one screen and one submit instead of a login that asks for the code afterwards.
    let (status, body) = api_json(api, Method::GET, "/api/auth/status", "", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["totp_hint"], serde_json::json!(true), "{body}");

    let credentials = serde_json::json!({
        "email": "test@ejemplo.com",
        "password": "contraseña-larga-123",
        "code": null
    });
    let (status, body, cookie) = post_json_full(api, "/api/auth/login", credentials.clone()).await;
    assert_eq!(
        status,
        StatusCode::PRECONDITION_REQUIRED,
        "the challenge is not a 401: {body}"
    );
    assert_eq!(body["totp_required"], serde_json::json!(true), "{body}");
    assert!(cookie.is_none(), "the challenge opens no session");

    // The code is the second step; with it the session opens.
    let secret = totp_rs::Secret::try_from_base32(&secret_b32).expect("secret");
    let totp = totp_rs::Builder::new()
        .with_secret(secret)
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_issuer(Some("Guaita"))
        .with_account_name("test@ejemplo.com")
        .build()
        .expect("totp");
    let code = totp.generate_current().to_string();
    let (status, body, cookie) = post_json_full(
        api,
        "/api/auth/login",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "code": code
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the code opens the session: {body}");
    let session_cookie = cookie.expect("login sets the session cookie");

    let (status, body) =
        api_json(api, Method::GET, "/api/auth/status", &session_cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], serde_json::json!(true), "{body}");
    assert_eq!(body["totp_hint"], serde_json::json!(false), "{body}");

    // Neither the challenge nor the successful login is a failed sign-in in the trail.
    let (_, body) = api_json(api, Method::GET, "/api/audit?limit=20", &session, None).await;
    let entries = body["entries"].as_array().expect("entries");
    let actions: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["action"].as_str())
        .collect();
    assert!(
        actions.contains(&"login.challenge"),
        "the challenge is audited as its own step: {actions:?}"
    );
    assert!(
        !actions.contains(&"login.failed"),
        "a correct password is never a failed login: {actions:?}"
    );
}

/// POST that carries a cookie and returns every `Set-Cookie` line: the sign-in sets two (the
/// session and the remembered browser).
async fn post_with_cookies(
    api: SocketAddr,
    path: &str,
    body: serde_json::Value,
    cookie: Option<&str>,
) -> (StatusCode, serde_json::Value, Vec<String>) {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}{path}"))
        .header("content-type", "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
    }
    let request = builder
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let resp = sender.send_request(request).await.expect("response");
    let status = resp.status();
    let cookies: Vec<String> = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).to_string())
        .collect();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value, cookies)
}

fn current_code(secret_b32: &str) -> String {
    let secret = totp_rs::Secret::try_from_base32(secret_b32).expect("secret");
    totp_rs::Builder::new()
        .with_secret(secret)
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_issuer(Some("Guaita"))
        .with_account_name("test@ejemplo.com")
        .build()
        .expect("totp")
        .generate_current()
        .to_string()
}

/// A browser remembered once types the code no more: the cookie replaces it, the password does
/// not move, and revoking it brings the code back.
#[tokio::test]
async fn a_remembered_browser_signs_in_without_the_code() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    let (status, body, _cookie) = post_json_full(
        api,
        "/api/auth/setup",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "totp": true
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "setup: {body}");
    let secret = body["totp"]["secret"]
        .as_str()
        .expect("setup returns the enrollment secret")
        .to_string();

    let (status, body, cookies) = post_with_cookies(
        api,
        "/api/auth/login",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "code": current_code(&secret),
            "remember": true,
            "device_name": "Firefox en Linux"
        }),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "the code opens the session: {body}");
    assert_eq!(cookies.len(), 2, "session and device: {cookies:?}");
    let session = cookies
        .iter()
        .find(|cookie| cookie.starts_with("guaita_session="))
        .expect("session cookie")
        .clone();
    let device = cookies
        .iter()
        .find(|cookie| cookie.starts_with("guaita_device="))
        .expect("device cookie")
        .clone();

    // The anonymous form knows this browser needs no code.
    let (status, body) = api_json(api, Method::GET, "/api/auth/status", &device, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["device_trusted"], serde_json::json!(true), "{body}");
    assert_eq!(body["authenticated"], serde_json::json!(false), "{body}");

    // The next sign-in: the password and the cookie, no code at all.
    let (status, body, cookies) = post_with_cookies(
        api,
        "/api/auth/login",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "code": null
        }),
        Some(&device),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the device opens the session: {body}"
    );
    assert_eq!(body["device_trusted"], serde_json::json!(true), "{body}");
    assert_eq!(cookies.len(), 1, "a known browser gets no new device");

    // The password is still the first factor.
    let (status, body, _cookies) = post_with_cookies(
        api,
        "/api/auth/login",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "no-es-la-buena",
            "code": null
        }),
        Some(&device),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // The list is for the account, with the label the form sent.
    let (status, body) = api_json(api, Method::GET, "/api/auth/devices", &session, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed = body["devices"].as_array().expect("devices");
    assert_eq!(listed.len(), 1, "{body}");
    assert_eq!(listed[0]["name"], serde_json::json!("Firefox en Linux"));
    let id = listed[0]["id"].as_str().expect("id").to_string();

    // Revoked: the code comes back.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/auth/devices/revoke",
        &session,
        Some(serde_json::json!({ "id": id })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body, _cookies) = post_with_cookies(
        api,
        "/api/auth/login",
        serde_json::json!({
            "email": "test@ejemplo.com",
            "password": "contraseña-larga-123",
            "code": null
        }),
        Some(&device),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_REQUIRED, "{body}");
    assert_eq!(body["totp_required"], serde_json::json!(true), "{body}");
}

#[tokio::test]
async fn a_rule_pack_goes_out_and_comes_back() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    let session = setup_session(api, "contraseña-larga-123").await;

    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules",
        &session,
        Some(serde_json::json!({
            "name": "Mine",
            "when": { "path": "^/zona" },
            "action": { "kind": "block" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let (status, headers, text) = api_raw(
        api,
        Method::GET,
        "/api/rules/export",
        Some(("cookie", session.as_str())),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let disposition = headers
        .get("content-disposition")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    assert!(disposition.contains("attachment"), "{disposition}");
    let pack: serde_json::Value = serde_json::from_str(&text).expect("the export is JSON");
    assert_eq!(pack["format"], serde_json::json!("guaita-rules"));
    let rules = pack["rules"].as_array().expect("rules");
    assert_eq!(rules.len(), 1, "only the custom rule travels: {rules:?}");
    assert_eq!(rules[0]["name"], serde_json::json!("Mine"));

    // Back into the same installation: the name exists, so nothing is duplicated.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules/import",
        &session,
        Some(pack.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["report"]["imported"].as_array().map(Vec::len),
        Some(0),
        "{body}"
    );
    assert_eq!(
        body["report"]["skipped"].as_array().map(Vec::len),
        Some(1),
        "{body}"
    );

    // A file that is not a pack is refused with the reason, not silently ignored.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules/import",
        &session,
        Some(serde_json::json!({ "format": "other" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .is_some_and(|error| error.contains("not a Guaita rule pack")),
        "{body}"
    );
}

#[tokio::test]
async fn el_cuerpo_de_peticion_llega_al_upstream_y_al_detalle() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (addr, _api, app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    let stream = TcpStream::connect(addr).await.expect("front");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(conn);

    let req = Request::builder()
        .method(Method::POST)
        .uri("/eco")
        .header("x-host-id", "app")
        .body(Full::new(Bytes::from_static(b"entrada de prueba")))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.expect("body");

    let (flows, _) = app.flows().list(10, None, None);
    let id = flows[0].id;
    assert_eq!(flows[0].request_bytes, 17);
    let detail = app.flows().get(id).expect("detail");
    assert_eq!(detail.request_body, "entrada de prueba");
    assert_eq!(detail.request_captured, 17);
}

#[tokio::test]
async fn sse_publica_el_inicio_y_el_fin_del_flujo() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let mut sse = TcpStream::connect(api).await.expect("sse");
    let request = format!(
        "GET /api/events HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse.write_all(request.as_bytes())
        .await
        .expect("sse request");

    let mut received = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = sse.read(&mut buf).await.expect("sse headers");
        assert!(n > 0, "the API closed the stream");
        received.extend_from_slice(&buf[..n]);
        if received.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&received).to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains("text/event-stream"), "{head}");

    // A normal request through the data plane must produce begin + finish.
    let mut front = TcpStream::connect(addr).await.expect("front");
    front
        .write_all(
            b"GET /x HTTP/1.1\r\nHost: app.local\r\nX-Host-Id: app\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("request");
    let mut _drain = Vec::new();
    let _ = front.read_to_end(&mut _drain).await;

    let mut events = String::from_utf8_lossy(&received).to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !(events.contains("event: begin") && events.contains("event: finish")) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "no SSE events: {events}"
        );
        let n = sse.read(&mut buf).await.expect("sse event");
        assert!(n > 0, "stream closed: {events}");
        events.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(events.contains("\"host_id\":\"app\""), "{events}");
}

/// Upstream that always replies with a given status (to test per-response counters).
async fn upstream_status(status: StatusCode) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream status");
    let addr = listener.local_addr().expect("addr upstream status");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from_static(b"denegado")))
                            .expect("response"),
                    )
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// Appends to the traffic log what nginx would have written for these requests, so the tailer
/// (and therefore the rules) can read them without running nginx.
fn append_traffic_log(dir: &std::path::Path, lines: &[(&str, &str, u16, &str)]) {
    use std::io::Write;
    let path = dir.join("logs/nginx-traffic.log");
    std::fs::create_dir_all(dir.join("logs")).expect("logs dir");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("traffic log");
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default();
    for (host, uri, status, ip) in lines {
        writeln!(
            file,
            r#"{{"ts":{ts:.3},"host":"{host}","status":{status},"bytes":0,"in":100,"rt":0.001,"ut":"-","method":"GET","uri":"{uri}","ip":"{ip}","proto":"HTTP/1.1","tls":"","us":"-","ua":"curl/8","qs":""}}"#
        )
        .expect("log line");
    }
}

/// One request through the data plane with a public client IP (private ones are allowlisted).
async fn data_request(
    addr: SocketAddr,
    method: Method,
    path: &str,
    ip: &str,
) -> (StatusCode, String) {
    let (status, _cookie, body) = data_request_cookie(addr, method, path, ip, None).await;
    (status, body)
}

/// The same, carrying a cookie and returning the `Set-Cookie` the core answered with: that is how
/// the visitor identity is handed out and how the visitor challenge and pass are proved.
async fn data_request_cookie(
    addr: SocketAddr,
    method: Method,
    path: &str,
    ip: &str,
    cookie: Option<&str>,
) -> (StatusCode, Option<String>, String) {
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(cookie) = cookie {
        headers.push(("cookie", cookie));
    }
    let (status, response_headers, body) =
        data_request_full(addr, method, path, ip, &headers, "").await;
    let set_cookie = response_headers
        .iter()
        .find(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.clone());
    (status, set_cookie, body)
}

/// The raw shape: extra headers and a body, for the challenge gate and the form it expects.
async fn data_request_full(
    addr: SocketAddr,
    method: Method,
    path: &str,
    ip: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (StatusCode, Vec<(String, String)>, String) {
    let stream = TcpStream::connect(addr).await.expect("front");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake");
    tokio::spawn(conn);
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://app.local{path}"))
        .header("x-host-id", "app")
        .header("x-forwarded-for", ip);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let req = builder
        .body(Full::new(Bytes::from(body.to_string())))
        .expect("request");
    let resp = sender.send_request(req).await.expect("response");
    let status = resp.status();
    let response_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).to_string(),
            )
        })
        .collect();
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        response_headers,
        String::from_utf8_lossy(&body).to_string(),
    )
}

#[tokio::test]
async fn las_reglas_bloquean_antes_de_llegar_al_upstream() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count.clone()).await;
    let (addr, _api, app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    let (status, _) = data_request(addr, Method::GET, "/.git/config", "203.0.113.40").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "the upstream must not receive the request"
    );

    // The flow is recorded as evidence, with the rule that acted.
    let (flows, _) = app.flows().list(10, None, None);
    let blocked = flows
        .iter()
        .find(|flow| flow.path == "/.git/config")
        .expect("block flow");
    assert_eq!(blocked.status, Some(404));
    assert_eq!(blocked.upstream, "regla:exploits-paths");

    // A normal route does arrive.
    let (status, body) = data_request(addr, Method::GET, "/ok", "203.0.113.40").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn el_reto_del_visitante_sparea_al_vecino_del_nat() {
    let upstream = upstream_h1(Arc::new(AtomicUsize::new(0))).await;
    let (addr, api, app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let ip = "203.0.113.70";

    // The first visit hands out the identity: without it there is nothing to name.
    let (status, cookie, _) = data_request_cookie(addr, Method::GET, "/", ip, None).await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.expect("the core issues the visitor cookie");
    assert!(cookie.starts_with("guaita_vid=v2."), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(cookie.contains("SameSite=Lax"), "{cookie}");
    assert!(cookie.contains("Max-Age="), "{cookie}");
    let pair = cookie.split(';').next().expect("name=value").to_string();

    // A cookie this installation signed for this client is not reissued.
    let (status, again, _) = data_request_cookie(addr, Method::GET, "/", ip, Some(&pair)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again, None, "a valid cookie is not replaced");

    // A cookie issued to another browser (a different User-Agent) was copied: it is ignored and
    // a fresh identity is handed out instead.
    let (status, headers, _) = data_request_full(
        addr,
        Method::GET,
        "/",
        ip,
        &[("cookie", &pair), ("user-agent", "OtroNavegador/1.0")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers
            .iter()
            .any(|(name, value)| name == "set-cookie" && value.starts_with("guaita_vid=v2.")),
        "{headers:?}"
    );

    // A rule that bans, with the host ladder configured by the panel.
    let session = setup_session(api, "contraseña-larga-123").await;
    let (status, body) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &session,
        Some(serde_json::json!({ "ban_steps": ["challenge", "challenge", "ip"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["host"]["ban_steps"],
        serde_json::json!(["challenge", "challenge", "ip"])
    );
    // The retired visitor step saved by an older release becomes a challenge, never an IP ban.
    let (status, body) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &session,
        Some(serde_json::json!({ "ban_steps": ["profile", "profile", "profile"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["host"]["ban_steps"],
        serde_json::json!(["challenge", "challenge", "challenge"])
    );
    let (status, body) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &session,
        Some(serde_json::json!({ "ban_steps": ["challenge", "challenge", "ip"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules",
        &session,
        Some(serde_json::json!({
            "name": "login por visita",
            "host_id": "app",
            "when": { "path": "^/login$" },
            "threshold": 2,
            "window_s": 600,
            "action": {
                "kind": "ban",
                "ttl_s": 3600,
                "escalate": [3600],
                "max_per_day": 10
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // The cookie minted on the first request does not name anybody yet; with the cookie in hand
    // the visitor is named, and the strike places a challenge on that visitor, not on the address.
    let (status, _, _) = data_request_cookie(addr, Method::GET, "/login", ip, Some(&pair)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = data_request_cookie(addr, Method::GET, "/login", ip, Some(&pair)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "the challenge is at the edge, not a 403"
    );

    let id = pair
        .trim_start_matches("guaita_vid=v2.")
        .split('.')
        .next()
        .expect("id")
        .to_string();
    assert!(app.rules().visitor_challenged(&id).is_some());
    assert!(
        app.rules().is_challenged(ip).is_none(),
        "the shared address is innocent"
    );
    assert!(app.rules().is_banned(ip).is_none());

    // ...and the address is not: another browser sharing that NAT keeps working.
    let (status, neighbour, _) = data_request_cookie(addr, Method::GET, "/login", ip, None).await;
    assert_eq!(status, StatusCode::OK, "{neighbour:?}");
    assert!(app.rules().is_banned(ip).is_none());

    // The panel lists the challenge with its visitor and lifts it by that id.
    let (status, body) = api_json(api, Method::GET, "/api/challenges", &session, None).await;
    assert_eq!(status, StatusCode::OK);
    let entries = body["challenges"].as_array().expect("list");
    assert!(
        entries.iter().any(|entry| entry["visitor"] == id.as_str()),
        "{body}"
    );
    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/challenges/{id}"),
        &session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(app.rules().visitor_challenged(&id).is_none());
}

#[tokio::test]
async fn an_unnamed_visitor_gets_a_challenge_instead_of_a_ban() {
    let upstream = upstream_h1(Arc::new(AtomicUsize::new(0))).await;
    let (addr, api, app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let ip = "203.0.113.71";

    let session = setup_session(api, "contraseña-larga-123").await;
    // A host whose ladder is the challenge on every strike: nobody is ever banned.
    let (status, body) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &session,
        Some(serde_json::json!({ "ban_steps": ["challenge", "challenge", "challenge"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules",
        &session,
        Some(serde_json::json!({
            "name": "reto",
            "host_id": "app",
            "when": { "path": "^/retos$" },
            "threshold": 1,
            "window_s": 600,
            "action": { "kind": "ban", "ttl_s": 600, "max_per_day": 10 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // Nobody to name: the address is challenged, and no ban names it.
    let (status, _, _) = data_request_cookie(addr, Method::GET, "/retos", ip, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        app.rules().is_banned(ip).is_none(),
        "the address is innocent"
    );
    let entry = app
        .rules()
        .is_challenged(ip)
        .expect("the address is on a challenge");
    assert_eq!(entry.rule_name, "reto");

    // nginx answered 418 and handed the request over: the page comes back with a token and
    // hands out the visitor cookie, so the pass can name whoever solves it.
    let (status, page_headers, page) = data_request_full(
        addr,
        Method::GET,
        "/retos",
        ip,
        &[("x-guaita-challenge", "1")],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("crypto.subtle.digest"), "{page}");
    assert!(
        page_headers
            .iter()
            .any(|(name, value)| name == "set-cookie" && value.starts_with("guaita_vid=v2.")),
        "{page_headers:?}"
    );
    let token = page
        .split("var token = \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("token")
        .to_string();

    // Solve it the way the page does: a digest with enough leading zeroes.
    let counter = (0..2_000_000u32)
        .find(|value| guaita::challenge::solution_ok(&token, &value.to_string()))
        .expect("a solution");
    let form = format!("token={token}&solution={counter}");
    let (status, headers, _) = data_request_full(
        addr,
        Method::POST,
        "/retos",
        ip,
        &[
            ("x-guaita-challenge", "1"),
            ("content-type", "application/x-www-form-urlencoded"),
        ],
        &form,
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER, "the pass is handed out");
    let pairs: Vec<String> = headers
        .iter()
        .filter(|(name, _)| name == "set-cookie")
        .map(|(_, value)| value.split(';').next().unwrap().to_string())
        .collect();
    let pass = pairs
        .iter()
        .find(|value| value.starts_with("guaita_pass=p1."))
        .cloned()
        .expect("guaita_pass");
    assert!(pass.contains("guaita_pass=p1."), "{pass}");
    let visitor = pairs
        .iter()
        .find(|value| value.starts_with("guaita_vid=v2."))
        .cloned()
        .expect("guaita_vid is issued with the pass");
    let pair = format!("{visitor}; {pass}");

    // With the pass and its visitor the same request reaches the app, even while the address
    // stays challenged.
    let (status, _, body) = data_request_full(
        addr,
        Method::GET,
        "/ok",
        ip,
        &[("x-guaita-challenge", "1"), ("cookie", &pair)],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "ok");

    // The pass of a visitor does not serve another: a different visitor cookie is challenged.
    let (status, _, body) = data_request_full(
        addr,
        Method::GET,
        "/ok",
        ip,
        &[
            ("x-guaita-challenge", "1"),
            ("cookie", &format!("guaita_vid=v2.0123456789abcdef0123456789abcdef.0000000000000000.0000000000000000; {pass}")),
        ],
        "",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("crypto.subtle.digest"), "{body}");

    // A wrong solution is answered with the page again, never with a ban.
    let (status, _, page) = data_request_full(
        addr,
        Method::POST,
        "/retos",
        ip,
        &[("x-guaita-challenge", "1")],
        "token=nonsense&solution=1",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.contains("crypto.subtle.digest"), "{page}");

    // The panel lifts it.
    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/challenges/{ip}"),
        &session,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(app.rules().is_challenged(ip).is_none());
}

#[tokio::test]
async fn tres_fallos_de_login_banean_la_ip() {
    let upstream = upstream_status(StatusCode::UNAUTHORIZED).await;
    let (addr, _api, app, dir) = start_core(vec![ip_first(host(
        "app",
        &format!("http://{upstream}"),
        false,
    ))])
    .await;
    // The traffic log is the source of the counters: nginx is the one that writes it.
    app.watch_traffic_log(dir.path().join("logs/nginx-traffic.log"));
    let ip = "203.0.113.50";

    for _ in 0..3 {
        let (status, _) = data_request(addr, Method::POST, "/login", ip).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Nothing is banned until the log is read: the counters live on the other side of the file.
    assert!(app.rules().is_banned(ip).is_none());
    append_traffic_log(
        dir.path(),
        &[
            ("app.local", "/login", 401, ip),
            ("app.local", "/login", 401, ip),
            ("app.local", "/login", 401, ip),
        ],
    );
    tokio::time::sleep(Duration::from_millis(2600)).await;

    let ban = app.rules().is_banned(ip).expect("ban after three failures");
    assert_eq!(ban.rule_id, "login-bruteforce");

    // The fourth attempt never reaches the upstream: 403 from the core.
    let (status, body) = data_request(addr, Method::POST, "/login", ip).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("IP blocked"), "{body}");

    // Private IPs still get through: the allowlist always wins, in the log path too.
    append_traffic_log(
        dir.path(),
        &[("app.local", "/login", 401, "192.168.1.7"); 6],
    );
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert!(app.rules().is_banned("192.168.1.7").is_none());
}

/// A receiver that answers every request with a fixed body (a community list, in tests).
async fn text_receiver(body: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind receiver");
    let addr = listener.local_addr().expect("addr receiver");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(move |_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(
                        body.as_bytes(),
                    ))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    addr
}

/// `operator` runs the server but cannot hand out credentials; `viewer` cannot even do that.
#[tokio::test]
async fn un_operador_gestiona_el_servidor_pero_no_las_credenciales() {
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let admin = setup_session(api, "unaClaveLarga1!").await;

    for (email, role) in [
        ("operador@guaita.local", "operator"),
        ("visor@guaita.local", "viewer"),
    ] {
        let (status, body) = api_json(
            api,
            Method::POST,
            "/api/users",
            &admin,
            Some(serde_json::json!({
                "email": email,
                "password": "unaClaveLarga123!",
                "role": role
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }

    let operator = login_session(api, "operador@guaita.local", "unaClaveLarga123!").await;
    let viewer = login_session(api, "visor@guaita.local", "unaClaveLarga123!").await;

    // What an operator does all day: it works.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &operator,
        Some(serde_json::json!({ "ip": "203.0.113.7", "ttl_s": 600 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = api_json(api, Method::GET, "/api/hosts", &operator, None).await;
    assert_eq!(status, StatusCode::OK);

    // What hands out access does not.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/users",
        &operator,
        Some(serde_json::json!({
            "email": "otro@guaita.local",
            "password": "unaClaveLarga123!",
            "role": "viewer"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/feed",
        &operator,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/notify",
        &operator,
        Some(serde_json::json!({ "channels": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Reading a token surface is fine; only writing it is not.
    let (status, _) = api_json(api, Method::GET, "/api/feed", &operator, None).await;
    assert_eq!(status, StatusCode::OK);

    // A viewer cannot ban anything.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &viewer,
        Some(serde_json::json!({ "ip": "203.0.113.8", "ttl_s": 600 })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api_json(api, Method::GET, "/api/hosts", &viewer, None).await;
    assert_eq!(status, StatusCode::OK);
}

/// The generated script hands the feed token to whoever downloads it, so it is an admin's read.
#[tokio::test]
async fn el_script_del_feed_lo_descarga_solo_un_administrador() {
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let admin = setup_session(api, "unaClaveLarga1!").await;

    // No token yet: there is nothing to put in the file.
    let (status, _headers, body) = api_raw(
        api,
        Method::GET,
        "/api/feed/script?kind=routeros&base=https%3A%2F%2Fguaita.example",
        Some(("cookie", &admin)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/feed",
        &admin,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let token = body["token"].as_str().expect("token").to_string();

    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/users",
        &admin,
        Some(serde_json::json!({
            "email": "operador@guaita.local",
            "password": "unaClaveLarga123!",
            "role": "operator"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let operator = login_session(api, "operador@guaita.local", "unaClaveLarga123!").await;
    let (status, _) = api_json(
        api,
        Method::GET,
        "/api/feed/script?kind=routeros&base=https%3A%2F%2Fguaita.example",
        &operator,
        None,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "the file carries the credential"
    );

    let (status, headers, body) = api_raw(
        api,
        Method::GET,
        "/api/feed/script?kind=routeros&base=https%3A%2F%2Fguaita.example&set=bans",
        Some(("cookie", &admin)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        headers
            .get("content-disposition")
            .and_then(|v| v.to_str().ok()),
        Some("attachment; filename=\"guaita-routeros.rsc\"")
    );
    assert!(
        body.contains(&format!("?token={token}&format=routeros&set=bans")),
        "the address and the token travel in the file: {body}"
    );
    assert!(body.contains("/import file-name=guaita.rsc"), "{body}");

    // A base that would end the quoted string is refused instead of escaped.
    let (status, body) = api_json(
        api,
        Method::GET,
        "/api/feed/script?kind=routeros&base=https%3A%2F%2Fx.example%2F%22%20%3B%20reboot",
        &admin,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

/// A community list is a dry run until it is told otherwise, and it never touches a manual ban.
#[tokio::test]
async fn una_lista_comunitaria_avisa_antes_de_banear_y_no_pisa_lo_manual() {
    let (_addr, api, app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let cookie = setup_session(api, "unaClaveLarga1!").await;
    let receiver = text_receiver("; a list\n203.0.113.5\n203.0.113.6\n192.168.1.99\n").await;

    // A manual ban on one of the addresses, so the test can prove it is not overwritten.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "203.0.113.5", "ttl_s": 3600, "reason": "by hand" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let source = |mode: &str| {
        serde_json::json!({
            "sources": [{
                "id": "test_list",
                "name": "Test list",
                "url": format!("http://{receiver}/list.txt"),
                "kind": "text",
                "mode": mode,
                "enabled": true,
                "ttl_hours": 24,
                "threshold": 0
            }]
        })
    };
    let (status, saved) = api_json(
        api,
        Method::PUT,
        "/api/lists",
        &cookie,
        Some(source("dry_run")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");

    // Dry run: it reports, it bans nothing.
    let (status, answer) = api_json(
        api,
        Method::POST,
        "/api/lists/test_list/refresh",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["report"]["parsed"], 3);
    assert_eq!(answer["report"]["banned"], 0);
    assert_eq!(answer["report"]["skipped_private"], 1);
    let (_, bans) = api_json(api, Method::GET, "/api/bans", &cookie, None).await;
    assert_eq!(bans["count"], 1, "{bans}");

    // Enforce: the two public addresses become bans, the manual one is left alone.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/lists",
        &cookie,
        Some(source("enforce")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, answer) = api_json(
        api,
        Method::POST,
        "/api/lists/test_list/refresh",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    assert_eq!(answer["report"]["banned"], 1);
    assert_eq!(answer["report"]["skipped_existing"], 1);
    let (_, bans) = api_json(api, Method::GET, "/api/bans", &cookie, None).await;
    assert_eq!(bans["count"], 2, "{bans}");
    let manual = bans["bans"]
        .as_array()
        .expect("bans")
        .iter()
        .find(|ban| ban["ip"] == "203.0.113.5")
        .expect("the manual ban");
    assert_eq!(manual["rule_name"], "manual");
    assert_eq!(manual["reason"], "by hand");

    // Clearing lifts what the list brought in and keeps the manual one.
    let (status, cleared) = api_json(
        api,
        Method::POST,
        "/api/lists/clear",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["removed"], 1);
    assert_eq!(
        cleared["bans"],
        serde_json::json!([serde_json::json!({
            "ip": "203.0.113.5",
            "host_id": "",
            "rule_id": "",
            "rule_name": "manual",
            "reason": "by hand",
            "manual": true,
            "created_at_ms": cleared["bans"][0]["created_at_ms"],
            "until_ms": cleared["bans"][0]["until_ms"],
            "strikes": cleared["bans"][0]["strikes"],
            "evidence": [],
        })])
    );
    assert!(app.rules().is_banned("203.0.113.6").is_none());
}

/// Instant notification receiver: keeps the signature header and the body of every POST.
async fn webhook_receiver() -> (SocketAddr, Arc<std::sync::Mutex<Vec<(String, String)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind receiver");
    let addr = listener.local_addr().expect("addr receiver");
    let seen: Arc<std::sync::Mutex<Vec<(String, String)>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let service = service_fn(move |req: Request<Incoming>| {
                    let sink = Arc::clone(&sink);
                    async move {
                        let signature = req
                            .headers()
                            .get("x-guaita-signature")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or_default()
                            .to_string();
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|body| body.to_bytes())
                            .unwrap_or_default();
                        sink.lock()
                            .expect("receiver lock")
                            .push((signature, String::from_utf8_lossy(&body).to_string()));
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok"))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    (addr, seen)
}

/// A ban is told to the channels that subscribe to it, signed with the secret they were given.
#[tokio::test]
async fn un_ban_avisa_al_webhook_firmado() {
    let (_addr, api, app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let cookie = setup_session(api, "unaClaveLarga1!").await;
    let (receiver, seen) = webhook_receiver().await;

    let (status, saved) = api_json(
        api,
        Method::PUT,
        "/api/notify",
        &cookie,
        Some(serde_json::json!({
            "channels": [{
                "id": "nid_test",
                "kind": "webhook",
                "name": "phone",
                "url": format!("http://{receiver}/hook"),
                "secret": "s3cr3t",
                "enabled": true,
                "events": ["ban"]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    // The answer never carries the URL path nor the secret.
    assert_eq!(
        saved["channels"][0]["url_host"],
        format!("http://{receiver}")
    );
    assert_eq!(saved["channels"][0]["secret_set"], true);
    assert!(!saved.to_string().contains("s3cr3t"), "{saved}");

    let (status, ban) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "198.51.100.9", "ttl_s": 60, "reason": "test ban" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ban}");

    // Delivery is asynchronous: wait for it, but never for long.
    let mut received = Vec::new();
    for _ in 0..40 {
        if let Some(first) = seen.lock().expect("lock").first().cloned() {
            received.push(first);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(received.len(), 1, "the webhook was not called");
    let (signature, body) = &received[0];
    assert!(signature.starts_with("sha256="), "{signature}");
    assert_eq!(signature.len(), "sha256=".len() + 64);
    let payload: serde_json::Value = serde_json::from_str(body).expect("json body");
    assert_eq!(payload["event"], "ban");
    assert_eq!(payload["severity"], "warning");
    assert!(
        payload["title"]
            .as_str()
            .unwrap_or_default()
            .contains("198.51.100.9"),
        "{body}"
    );
    assert!(
        payload["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("test ban"),
        "{body}"
    );
    assert!(app.rules().is_banned("198.51.100.9").is_some());
}

/// A channel that does not subscribe to the event is not called.
#[tokio::test]
async fn un_canal_suscrito_a_otra_cosa_no_recibe_el_ban() {
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let cookie = setup_session(api, "unaClaveLarga1!").await;
    let (receiver, seen) = webhook_receiver().await;
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/notify",
        &cookie,
        Some(serde_json::json!({
            "channels": [{
                "id": "nid_disk",
                "kind": "webhook",
                "name": "disk only",
                "url": format!("http://{receiver}/hook"),
                "events": ["disk"]
            }]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "198.51.100.10", "ttl_s": 60 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        seen.lock().expect("lock").is_empty(),
        "it should not have been called"
    );
}

/// The ban feed is what another firewall pulls: its own token, no session, and the formats a
/// router, ipset or nft consume without a client library.
#[tokio::test]
async fn el_feed_de_bans_habla_por_su_token_y_caduca_con_el_ban() {
    let (_addr, api, app, _dir) =
        start_core(vec![host("app", "http://127.0.0.1:18091", false)]).await;
    let cookie = setup_session(api, "unaClaveLarga1!").await;
    app.rules()
        .ban_manual("203.0.113.77", 3600, "manual ban from the panel")
        .expect("ban");

    // Without the token the feed says nothing, not even how many bans there are.
    let (status, _, body) = api_raw(api, Method::GET, "/api/bans/feed", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");

    // The token comes from the panel and is shown once.
    let (status, issued) = api_json(
        api,
        Method::POST,
        "/api/feed",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{issued}");
    let token = issued["token"].as_str().expect("token").to_string();
    assert!(token.starts_with("gft_"), "{token}");
    let (status, info) = api_json(api, Method::GET, "/api/feed", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(info["configured"], true);
    assert_eq!(info["token_hint"], issued["token_hint"]);

    // A wrong token is refused.
    let (status, _, _) = api_raw(api, Method::GET, "/api/bans/feed?token=gft_deadbeef", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Plain list: one address per line, like every firewall feed of this kind.
    let feed = format!("/api/bans/feed?token={token}");
    let (status, headers, text) = api_raw(api, Method::GET, &feed, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(text, "203.0.113.77\n");
    assert_eq!(
        headers
            .get("x-guaita-bans")
            .and_then(|value| value.to_str().ok()),
        Some("1")
    );
    assert_eq!(
        headers
            .get("cache-control")
            .and_then(|value| value.to_str().ok()),
        Some("no-store")
    );
    let etag = headers
        .get("etag")
        .and_then(|value| value.to_str().ok())
        .expect("etag")
        .to_string();

    // A poll with the same validator costs a 304 and no body.
    let (status, _, text) = api_raw(
        api,
        Method::GET,
        &feed,
        Some(("if-none-match", etag.as_str())),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert_eq!(text, "");

    // ipset and nft carry the timeout, so the blocking device expires the entry by itself.
    let (_, _, text) = api_raw(api, Method::GET, &format!("{feed}&format=ipset"), None).await;
    assert!(
        text.contains("add guaita_banned 203.0.113.77 timeout"),
        "{text}"
    );
    let (_, _, text) = api_raw(
        api,
        Method::GET,
        &format!("{feed}&format=nft&set=blocked"),
        None,
    )
    .await;
    assert!(text.contains("add set inet guaita_bans blocked"), "{text}");
    assert!(
        text.contains("add element inet guaita_bans blocked { 203.0.113.77"),
        "{text}"
    );
    let (_, _, text) = api_raw(api, Method::GET, &format!("{feed}&format=json"), None).await;
    let value: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(value["bans"][0]["ip"], "203.0.113.77");
    let (status, _, _) = api_raw(api, Method::GET, &format!("{feed}&format=yaml"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Revoking cuts it immediately.
    let (status, _) = api_json(api, Method::DELETE, "/api/feed", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = api_raw(api, Method::GET, &feed, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// The panel host is the operator's way back in — but only from the local networks. A banned
/// internet address is cut there too, or the exemption would leave the sign-in open to whoever got
/// itself blocked. The upstream is the harness' own admin port, so `serves_panel` matches.
#[tokio::test]
async fn el_host_del_panel_solo_abre_la_puerta_a_la_red_local() {
    let (addr, _api, app, _dir) = start_core(vec![host(
        "app",
        &format!("http://127.0.0.1:{}", 18090),
        false,
    )])
    .await;

    let public = "203.0.113.60";
    let local = "192.168.1.20";
    app.rules().ban_manual(public, 60, "test").expect("ban");
    app.rules().ban_manual(local, 60, "test").expect("ban");

    // The internet address is cut on the panel host like anywhere else.
    let (status, body) = data_request(addr, Method::GET, "/admin/", public).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert!(body.contains("IP blocked"), "{body}");

    // The local one gets through: the panel must never be closed to the LAN.
    let (status, body) = data_request(addr, Method::GET, "/admin/", local).await;
    assert_ne!(
        status,
        StatusCode::FORBIDDEN,
        "a local source is let in: {body}"
    );
}

/// A two-factor sign-in always passes through a 428 (the code step). If the rules counted it, an
/// operator signing in twice would ban himself from his own panel, which is what happened.
#[tokio::test]
async fn la_pantalla_del_codigo_no_cuenta_como_fallo_de_login() {
    let upstream = upstream_status(StatusCode::PRECONDITION_REQUIRED).await;
    let (_addr, _api, app, dir) = start_core(vec![ip_first(host(
        "app",
        &format!("http://{upstream}"),
        false,
    ))])
    .await;
    app.watch_traffic_log(dir.path().join("logs/nginx-traffic.log"));
    let ip = "203.0.113.52";

    // Six code screens (three sign-ins) on the panel's own path: no strike, no ban.
    append_traffic_log(
        dir.path(),
        &[("app.local", "/admin/api/auth/login", 428, ip); 6],
    );
    tokio::time::sleep(Duration::from_millis(2600)).await;
    assert!(
        app.rules().is_banned(ip).is_none(),
        "the code screen is a step of the sign-in, not a failure"
    );

    // A wrong code is still a 401 and still counts: the third one bans.
    append_traffic_log(
        dir.path(),
        &[("app.local", "/admin/api/auth/login", 401, ip); 3],
    );
    tokio::time::sleep(Duration::from_millis(2600)).await;
    let ban = app.rules().is_banned(ip).expect("a wrong code still bans");
    assert_eq!(ban.rule_id, "login-bruteforce");
}

#[tokio::test]
async fn sin_log_de_trafico_el_core_cuenta_en_el_camino() {
    // The log off: the counters fall back to the request path, or nothing would count at all.
    let upstream = upstream_status(StatusCode::UNAUTHORIZED).await;
    let (addr, _api, app, _dir) = start_core(vec![ip_first(host(
        "app",
        &format!("http://{upstream}"),
        false,
    ))])
    .await;
    app.logging()
        .set(guaita::logging::LogPrefs {
            traffic: false,
            ..Default::default()
        })
        .expect("prefs");
    let ip = "203.0.113.51";
    for _ in 0..3 {
        let (status, _) = data_request(addr, Method::POST, "/login", ip).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        app.rules().is_banned(ip).map(|ban| ban.rule_id),
        Some("login-bruteforce".to_string())
    );
}

#[tokio::test]
async fn a_404_storm_bans_the_scanner_without_inspection() {
    // A directory scanner against a host the core does not inspect: nginx answers and logs, and
    // the rules only see what the log says.
    let upstream = upstream_status(StatusCode::NOT_FOUND).await;
    let mut web = host("app", &format!("http://{upstream}"), false);
    web.inspect = false;
    let (addr, _api, app, dir) = start_core(vec![ip_first(web)]).await;
    app.watch_traffic_log(dir.path().join("logs/nginx-traffic.log"));
    let ip = "203.0.113.70";

    let paths: Vec<String> = (1..=20).map(|n| format!("/no-existe-{n}")).collect();
    let lines: Vec<(&str, &str, u16, &str)> = paths
        .iter()
        .map(|path| ("app.local", path.as_str(), 404, ip))
        .collect();
    append_traffic_log(dir.path(), &lines);
    tokio::time::sleep(Duration::from_millis(2600)).await;

    let ban = app.rules().is_banned(ip).expect("ban after twenty 404s");
    assert_eq!(ban.rule_id, "scanner-404-storm");

    // From there the ban also cuts in the core (and nginx gets it through its geo map).
    let (status, body) = data_request(addr, Method::GET, "/", ip).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.contains("IP blocked"), "{body}");
}

#[tokio::test]
async fn la_api_de_acciones_gestiona_reglas_y_bans() {
    let (_addr, api, _app, dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    // The sample rules come seeded.
    let (status, body) = api_json(api, Method::GET, "/api/rules", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let rules = body["rules"].as_array().expect("rules");
    assert!(rules.iter().any(|rule| rule["id"] == "login-bruteforce"));
    assert!(rules.iter().any(|rule| rule["id"] == "exploits-paths"));

    // A partial PATCH disables without requiring the whole rule.
    let (status, _) = api_json(
        api,
        Method::PATCH,
        "/api/rules/login-bruteforce",
        &cookie,
        Some(serde_json::json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = api_json(api, Method::GET, "/api/rules", &cookie, None).await;
    let rule = body["rules"]
        .as_array()
        .expect("rules")
        .iter()
        .find(|rule| rule["id"] == "login-bruteforce")
        .expect("login-bruteforce");
    assert_eq!(rule["enabled"], false);

    // Create a custom rule: the id is derived from the name.
    let created = serde_json::json!({
        "name": "Probar solo mi ruta",
        "when": { "path": "^/privado", "query": "", "method": "GET", "agent": "", "status": [] },
        "threshold": 0,
        "window_s": 0,
        "action": {
            "kind": "status", "status": 418, "body": "teapot", "to": "",
            "ttl_s": 3600, "escalate": [], "max_per_day": 0
        }
    });
    let (status, body) = api_json(api, Method::POST, "/api/rules", &cookie, Some(created)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let id = body["rule"]["id"].as_str().expect("id").to_string();
    assert_eq!(id, "probar-solo-mi-ruta");

    // The custom one is deleted; the sample one is not.
    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/rules/{id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api_json(
        api,
        Method::DELETE,
        "/api/rules/exploits-paths",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Manual ban and lifting it.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "198.51.100.9", "ttl_s": 3600, "reason": "prueba" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, body) = api_json(api, Method::GET, "/api/bans", &cookie, None).await;
    assert_eq!(body["count"], 1);
    let (status, _) = api_json(api, Method::DELETE, "/api/bans/198.51.100.9", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = api_json(api, Method::GET, "/api/bans", &cookie, None).await;
    assert_eq!(body["count"], 0);

    // The rule was disabled above to test PATCH: switch it back on to simulate it.
    let (status, _) = api_json(
        api,
        Method::PATCH,
        "/api/rules/login-bruteforce",
        &cookie,
        Some(serde_json::json!({ "enabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Simulation with nothing to read: it answers and says where it looked.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules/login-bruteforce/simulate",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["matches"], 0);
    assert_eq!(
        body["source"], "flows",
        "without a log it falls back to the flows"
    );

    // With the traffic log there it reads the log: every host, inspected or not, and the path
    // matched wherever the login sits.
    append_traffic_log(
        dir.path(),
        &[
            ("app.local", "/loquesea/login", 401, "203.0.113.55"),
            ("app.local", "/loquesea/login", 401, "203.0.113.55"),
            ("app.local", "/loquesea/login", 401, "203.0.113.55"),
        ],
    );
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/rules/login-bruteforce/simulate",
        &cookie,
        Some(serde_json::json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["source"], "log");
    assert_eq!(body["matches"], 3);
    let offenders = body["offenders"].as_array().expect("offenders");
    assert_eq!(offenders.len(), 1, "{body}");
    assert_eq!(offenders[0]["ip"], "203.0.113.55");
}

#[tokio::test]
async fn una_regla_dom_reescribe_el_cuerpo_solo_donde_esta_vinculada() {
    let upstream = upstream_html().await;
    let (addr, _api, app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    let created = app
        .rules()
        .create(
            serde_json::from_value(serde_json::json!({
                "name": "Banner",
                "when": { "path": "^/$", "query": "", "method": "", "agent": "", "status": [] },
                "threshold": 0,
                "window_s": 0,
                "action": {
                    "kind": "dom", "status": 0, "body": "", "to": "",
                    "find": "</body>", "replace": "<script src=\"/guaita.js\"></script></body>",
                    "max_bytes": 0, "ttl_s": 3600, "escalate": [], "max_per_day": 0
                }
            }))
            .expect("valid rule"),
        )
        .expect("create dom rule");

    // The library alone does not act: without a binding the body arrives intact.
    let (status, body) = data_request(addr, Method::GET, "/", "203.0.113.60").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "<html><body>hola</body></html>");

    // With the host binding, the body is rewritten.
    app.rules()
        .upsert_binding(
            "app",
            Binding {
                rule_id: created.id.clone(),
                enabled: true,
                dry_run: None,
                action: None,
            },
        )
        .expect("binding");
    let (status, body) = data_request(addr, Method::GET, "/", "203.0.113.61").await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.contains("guaita.js"), "{body}");
    assert!(
        body.contains("hola"),
        "the rest of the body is preserved: {body}"
    );

    // The impact shows up in the activity as a rewrite.
    let overview = app.rules().overview();
    assert!(
        overview["recent"]
            .as_array()
            .expect("recent")
            .iter()
            .any(|hit| hit["rule_id"] == created.id && hit["action"] == "rewrite"),
        "{overview}"
    );

    // A route that does not match stays intact.
    let (status, body) = data_request(addr, Method::GET, "/otra", "203.0.113.62").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "<html><body>hola</body></html>");
}

#[tokio::test]
async fn la_api_gestiona_las_acciones_por_host() {
    let (_addr, api, app, _dir) = start_core(vec![host("app", "http://127.0.0.1:9", false)]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    // On startup, the host adopts the built-in rules as bindings.
    let (status, body) = api_json(api, Method::GET, "/api/hosts/app/actions", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["inspect"], true);
    let bindings = body["bindings"].as_array().expect("bindings");
    assert!(
        bindings
            .iter()
            .any(|binding| binding["rule_id"] == "exploits-paths")
    );
    assert!(!body["rules"].as_array().expect("rules").is_empty());

    // Disabling it here does not disable it in the library or on another host.
    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/hosts/app/actions/exploits-paths",
        &cookie,
        Some(serde_json::json!({ "enabled": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let info = RequestInfo {
        host_id: "app",
        method: "GET",
        path: "/.git/config",
        query: "",
        client_ip: "203.0.113.70",
        user_agent: "curl/8",

        profile: "",
    };
    assert_eq!(app.rules().check_request(&info), Decision::Pass);

    // Host-specific parameters: a 410 instead of the library's 404.
    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/hosts/app/actions/exploits-paths",
        &cookie,
        Some(serde_json::json!({
            "enabled": true,
            "action": {
                "kind": "status", "status": 410, "body": "gone", "to": "",
                "find": "", "replace": "", "max_bytes": 0,
                "ttl_s": 3600, "escalate": [], "max_per_day": 0
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(app.rules().check_request(&info).status(), Some(410));

    // Removing it from the host takes it out of its list but not out of the library.
    let (status, _) = api_json(
        api,
        Method::DELETE,
        "/api/hosts/app/actions/exploits-paths",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(app.rules().check_request(&info), Decision::Pass);
    assert!(app.rules().get("exploits-paths").is_some());
}

#[tokio::test]
async fn la_api_de_red_valida_los_puertos_publicos() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    // The snapshot exposes the effective ports (0 in tests: whatever the environment says).
    let (status, body) = api_json(api, Method::GET, "/api/system/network", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["hosts_port"], 18091);
    assert_eq!(body["https_port"], 8443);

    // Out of range and duplicates are rejected without touching nginx.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/system/network",
        &cookie,
        Some(serde_json::json!({ "hosts_port": 70000 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/system/network",
        &cookie,
        Some(serde_json::json!({ "hosts_port": 8080, "https_port": 8080 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Saving other preferences does not overwrite the ports.
    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/system/network",
        &cookie,
        Some(serde_json::json!({ "disabled": [], "tailscale": [] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["hosts_port"], 18091);
    assert_eq!(body["https_port"], 8443);
}

#[tokio::test]
async fn cada_guardado_sella_la_configuracion_con_su_generacion() {
    if std::process::Command::new("nginx")
        .arg("-v")
        .output()
        .is_err()
    {
        return;
    }
    let (_addr, api, _app, dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/system/network",
        &cookie,
        Some(serde_json::json!({ "hosts_port": 8092, "https_port": 8443 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The running master is asked for this on every reload: the placeholder must be replaced by
    // a fresh token, or the core would be comparing against a constant.
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).expect("nginx.conf");
    assert!(conf.contains("location = /_guaita/version {"), "{conf}");
    assert!(
        !conf.contains("GUAITA_PENDING_VERSION"),
        "the placeholder must never reach nginx: {conf}"
    );
    let token = conf
        .split("return 200 \"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("marker");
    assert_eq!(token.len(), 32, "128-bit token, got {token:?}");
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()), "{token}");

    // No master is running here: there is nothing to confirm, and that is not an error.
    let (_, state) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    assert!(state["served_version"].is_null(), "{state}");
    assert!(state["reload_error"].is_null(), "{state}");
}

#[tokio::test]
async fn cambiar_el_puerto_publico_reaplica_nginx_y_lo_persiste() {
    // Without the nginx binary there is nothing to apply; the rest of the suite does not need it.
    if std::process::Command::new("nginx")
        .arg("-v")
        .output()
        .is_err()
    {
        return;
    }
    let (_addr, api, _app, dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/system/network",
        &cookie,
        Some(serde_json::json!({ "hosts_port": 8080, "https_port": 8443 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["hosts_port"], 8080);

    // The nginx status and the rendered configuration carry the new port.
    let (_, state) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    assert_eq!(state["hosts_port"], 8080);
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).expect("nginx.conf");
    assert!(conf.contains("listen 8080"), "{conf}");

    // The preference is saved for the next startup.
    let prefs = std::fs::read_to_string(dir.path().join("network.json")).expect("network.json");
    let prefs: serde_json::Value = serde_json::from_str(&prefs).expect("json");
    assert_eq!(prefs["hosts_port"], 8080);
}

#[tokio::test]
async fn la_api_de_almacenamiento_apaga_logs_y_persiste() {
    // Without nginx there is nothing to validate against; the rest of the suite does not need it.
    if std::process::Command::new("nginx")
        .arg("-v")
        .output()
        .is_err()
    {
        return;
    }
    let (_addr, api, _app, dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    let (status, body) = api_json(api, Method::GET, "/api/system/storage", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefs"]["access"], true);
    assert!(
        body["disk"]["total_bytes"].as_u64().unwrap_or(0) > 0,
        "{body}"
    );

    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/system/storage",
        &cookie,
        Some(serde_json::json!({
            "access": false,
            "traffic": false,
            "stream": false,
            "error": false,
            "alert_percent": 80
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefs"]["access"], false);
    assert_eq!(body["prefs"]["alert_percent"], 80);

    // The applied configuration stops writing every log and never falls back to nginx's default.
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).expect("nginx.conf");
    assert!(conf.contains("access_log off;"), "{conf}");
    assert!(!conf.contains("nginx-access.log"), "{conf}");
    assert!(conf.contains("error_log /dev/null warn;"), "{conf}");

    // The preference survives a restart.
    let raw = std::fs::read_to_string(dir.path().join("logging.json")).expect("logging.json");
    let prefs: serde_json::Value = serde_json::from_str(&raw).expect("json");
    assert_eq!(prefs["traffic"], false);
    assert_eq!(prefs["alert_percent"], 80);

    // The logs view tells the panel that the file is no longer written.
    let (status, body) = api_json(api, Method::GET, "/api/logs?file=access", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);

    // Out-of-range thresholds are rejected without touching the saved preferences.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/system/storage",
        &cookie,
        Some(serde_json::json!({ "alert_percent": 99 })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn el_historial_de_bans_sobrevive_y_se_apaga_con_el_almacenamiento() {
    let (_addr, api, _app, dir) = start_core(vec![]).await;
    let cookie = setup_session(api, "clave-de-prueba-1234").await;

    // A ban is remembered beyond its own life.
    let (status, body) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({
            "ip": "203.0.113.205",
            "ttl_s": 900,
            "reason": "prueba de historial"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = api_json(api, Method::GET, "/api/bans/history", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["count"], 1, "{body}");
    assert_eq!(body["entries"][0]["ip"], "203.0.113.205");
    assert_eq!(body["entries"][0]["rule_name"], "manual");
    assert_eq!(body["on_disk"], true, "{body}");
    assert!(dir.path().join("ban-history.json").exists());

    let (status, _) = api_json(
        api,
        Method::DELETE,
        "/api/bans/203.0.113.205",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = api_json(api, Method::GET, "/api/bans/history", &cookie, None).await;
    assert_eq!(
        body["count"], 1,
        "lifting a ban does not erase it from the history: {body}"
    );

    // The switch that saves disk space deletes it. It goes through the nginx pipeline, so it
    // needs nginx to validate the render.
    if std::process::Command::new("nginx")
        .arg("-v")
        .output()
        .is_err()
    {
        return;
    }
    let (status, body) = api_json(
        api,
        Method::PUT,
        "/api/system/storage",
        &cookie,
        Some(serde_json::json!({ "history": false })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["prefs"]["history"], false);
    assert_eq!(body["history"]["enabled"], false, "{body}");
    assert!(
        !dir.path().join("ban-history.json").exists(),
        "the file goes"
    );
    assert!(
        !dir.path().join("stats.json").exists(),
        "and the traffic one"
    );

    // The bans themselves are live state: they are not the history file.
    assert!(dir.path().join("bans.json").exists());

    let (_, body) = api_json(api, Method::GET, "/api/bans/history", &cookie, None).await;
    assert_eq!(body["on_disk"], false, "{body}");

    // A new ban with the history off leaves no file behind…
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "203.0.113.206", "ttl_s": 900 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(!dir.path().join("ban-history.json").exists());

    // …and turning it back on writes again, from that point.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/system/storage",
        &cookie,
        Some(serde_json::json!({ "history": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/bans",
        &cookie,
        Some(serde_json::json!({ "ip": "203.0.113.207", "ttl_s": 900 })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    assert!(dir.path().join("ban-history.json").exists());
}

#[tokio::test]
async fn el_modo_desarrollo_entra_sin_sesion() {
    let (_addr, api, _app, _dir) = start_core_as(vec![], Some("dev@guaita.local")).await;

    let (status, body) = api_json(api, Method::GET, "/api/auth/status", "", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["authenticated"], true);
    assert_eq!(body["role"], "admin");
    assert_eq!(body["email"], "dev@guaita.local");
    assert_eq!(body["dev"], true);

    // A protected endpoint works without a cookie, and mutations count as administrator.
    let (status, _) = api_json(api, Method::GET, "/api/users", "", None).await;
    assert_eq!(status, StatusCode::OK);

    // Without the flag the same endpoint still rejects an anonymous request.
    let (_addr2, api2, _app2, _dir2) = start_core(vec![]).await;
    let (status, _) = api_json(api2, Method::GET, "/api/users", "", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn la_api_gestiona_usuarios_y_listas_de_acceso() {
    let (_addr, api, _app, dir) = start_core(vec![host("app", "http://127.0.0.1:1", false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    // User with password: the hash is stored, never the password.
    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/access/users",
        &cookie,
        Some(serde_json::json!({ "name": "ana", "password": "clave-larga" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    let hash = payload["user"]["hash"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(hash.starts_with("$apr1$"), "{payload}");
    assert!(!hash.contains("clave-larga"), "{payload}");
    let user_id = payload["user"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // List with users and one allowed network.
    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/access/lists",
        &cookie,
        Some(serde_json::json!({
            "name": "internos",
            "users": [user_id],
            "allow": ["10.0.0.0/8"],
            "deny": []
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    let list_id = payload["list"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Bind the list to the host: nginx gets auth_basic and the htpasswd appears.
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({ "access_lists": [list_id] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let htpasswd = dir.path().join("access/app.htpasswd");
    assert!(htpasswd.exists(), "missing the htpasswd");
    let body = std::fs::read_to_string(&htpasswd).unwrap();
    assert!(body.starts_with("ana:$apr1$"), "{body}");
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(conf.contains("auth_basic \"guaita\";"), "{conf}");
    assert!(conf.contains("allow 10.0.0.0/8;"), "{conf}");
    assert!(
        conf.contains("auth_basic off;"),
        "the ACME challenge does not authenticate"
    );

    // Deleting the user removes it from the list and leaves the host without a password.
    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/access/users/{user_id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!htpasswd.exists(), "the host's htpasswd must disappear");
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(!conf.contains("auth_basic \"guaita\";"), "{conf}");
    // The list's IP rule is still in force.
    assert!(conf.contains("allow 10.0.0.0/8;"), "{conf}");
}

#[tokio::test]
async fn forzar_https_activa_tls_y_redirige() {
    let (_addr, api, _app, dir) = start_core(vec![host("app", "http://127.0.0.1:1", false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "force_https": true,
            "hsts": true,
            "locations": [
                { "path": "/api", "upstream": "http://127.0.0.1:9" }
            ]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["host"]["tls"], true, "forcing HTTPS turns on TLS");

    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(
        conf.contains("return 301 https://$host$request_uri;"),
        "{conf}"
    );
    assert!(
        conf.contains("add_header Strict-Transport-Security"),
        "missing HSTS: {conf}"
    );
    assert!(
        conf.contains("location ^~ /api {"),
        "missing the custom location"
    );
    assert!(
        dir.path().join("certs/app/fullchain.pem").exists(),
        "without TLS there is no certificate"
    );
}

#[tokio::test]
async fn la_api_gestiona_proxies_de_capa_4() {
    let (_addr, api, _app, dir) = start_core(vec![host("app", "http://127.0.0.1:1", false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/streams",
        &cookie,
        Some(serde_json::json!({
            "name": "Postgres",
            "listen_port": 15432,
            "protocol": "tcp",
            "targets": ["127.0.0.1:5432", "127.0.0.1:5433"],
            "balance": "least_conn",
            "proxy_protocol": false
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    assert_eq!(
        payload["ok"], true,
        "nginx rejected the stream block: {payload}"
    );
    let id = payload["stream"]["id"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // The config validated by `nginx -t` carries the stream block with its upstream.
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(conf.contains("\nstream {"), "{conf}");
    assert!(conf.contains("upstream guaita_stream_"), "{conf}");
    assert!(conf.contains("listen 15432;"), "{conf}");
    assert!(conf.contains("least_conn;"), "{conf}");

    // A panel port cannot be taken.
    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/streams",
        &cookie,
        Some(serde_json::json!({
            "name": "Choca",
            "listen_port": 18090,
            "protocol": "tcp",
            "targets": ["127.0.0.1:5432"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");

    // Change the target and delete.
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        &format!("/api/streams/{id}"),
        &cookie,
        Some(serde_json::json!({ "targets": ["127.0.0.1:6432"] })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(conf.contains("127.0.0.1:6432"), "{conf}");

    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/streams/{id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).unwrap();
    assert!(!conf.contains("listen 15432;"), "{conf}");
}

#[tokio::test]
async fn un_upstream_https_con_inspeccion_negocia_tls() {
    let count = Arc::new(AtomicUsize::new(0));
    // A plain port: if the core spoke plain HTTP, the request would go through.
    let upstream = upstream_h1(count.clone()).await;
    let (addr, _api, _app, _dir) =
        start_core(vec![host("app", &format!("https://{upstream}"), false)]).await;

    let (status, body) = data_request(addr, Method::GET, "/ok", "203.0.113.60").await;
    assert_eq!(
        status,
        StatusCode::BAD_GATEWAY,
        "the TLS handshake against a plain port must fail"
    );
    // The upstream accepts the TCP (that is the handshake attempt), but does not serve HTTP.
    assert_ne!(
        body, "ok",
        "the core cannot speak in the clear with an https upstream"
    );
}

/// A real self-signed CA: nginx parses the bundle at config time, so a fake PEM would fail.
fn test_ca_pem() -> String {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params =
        rcgen::CertificateParams::new(vec!["guaita-test-ca".to_string()]).expect("params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.self_signed(&key).expect("cert").pem()
}

#[tokio::test]
async fn limites_auth_y_mtls_llegan_al_render_y_a_nginx() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (addr, api, _app, dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let ca = test_ca_pem();
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "tls": true,
            "http2": true,
            "gzip": true,
            "limits": { "rps": 5, "burst": 10, "connections": 4 },
            "forward_auth": {
                "url": "http://127.0.0.1:9/verify",
                "login_url": "https://auth.local/login",
                "timeout_ms": 1200
            },
            "client_tls": { "mode": "required", "ca_pem": ca, "headers": true }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");

    // The CA bundle is written before `nginx -t`, in the config directory.
    let ca_file = dir.path().join("client-ca").join("app.pem");
    assert!(ca_file.is_file(), "missing {}", ca_file.display());

    let conf = std::fs::read_to_string(dir.path().join("nginx.conf")).expect("nginx.conf");
    for needle in [
        "limit_req_zone $guaita_limit_key zone=guaita_rl_app:10m rate=5r/s;",
        "limit_req zone=guaita_rl_app burst=10 nodelay;",
        "limit_conn guaita_cl_app 4;",
        "limit_req_status 429;",
        "http2 on;",
        "gzip on;",
        "auth_request /_guaita_forward_auth;",
        "location = /_guaita_forward_auth {",
        "ssl_verify_client on;",
        "X-Client-Verify",
    ] {
        assert!(conf.contains(needle), "missing {needle} in\n{conf}");
    }

    // A CA that is not a PEM is rejected before touching nginx.
    let (status, payload) = api_json(
        api,
        Method::PATCH,
        "/api/hosts/app",
        &cookie,
        Some(serde_json::json!({
            "client_tls": { "mode": "required", "ca_pem": "nope", "headers": false }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");

    // The values survive a reload and the render keeps them.
    let (status, payload) = api_json(api, Method::GET, "/api/hosts/app", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["host"]["limits"]["rps"], 5);
    assert_eq!(payload["host"]["client_tls"]["mode"], "required");
    assert_eq!(payload["host"]["http2"], true);
    let _ = addr;
}

#[tokio::test]
async fn muted_ips_and_the_structured_logs_endpoints_answer() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;
    let cookie = setup_session(api, "contraseña-larga-123").await;

    let (status, payload) = api_json(api, Method::GET, "/api/muted", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["max"], 20);
    assert!(payload["entries"].as_array().expect("entries").is_empty());

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/muted",
        &cookie,
        Some(serde_json::json!({ "network": "not-an-ip" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    assert!(payload["error"].is_string(), "{payload}");

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/muted",
        &cookie,
        Some(serde_json::json!({ "network": "203.0.113.7", "note": "a probe" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{payload}");
    assert_eq!(payload["entry"]["network"], "203.0.113.7/32");
    let id = payload["entry"]["id"].as_u64().expect("id");

    let (status, payload) = api_json(
        api,
        Method::POST,
        "/api/muted",
        &cookie,
        Some(serde_json::json!({ "network": "203.0.113.7" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{payload}");

    // The structured endpoints answer even with an empty ring and no error log on disk.
    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/stats/requests?page=1&page_size=50",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["total"], 0);
    assert!(payload["entries"].is_array(), "{payload}");

    let (status, payload) =
        api_json(api, Method::GET, "/api/stats/ip/203.0.113.7", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["profile"]["ip"], "203.0.113.7");
    assert_eq!(payload["profile"]["muted"], true);
    assert_eq!(payload["banned"], false);

    let (status, payload) =
        api_json(api, Method::GET, "/api/stats/ip/not-an-ip", &cookie, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");

    let (status, payload) =
        api_json(api, Method::GET, "/api/stats/map?hours=1", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["ips"].is_array(), "{payload}");
    assert_eq!(payload["unique_ips"], 0);
    assert!(payload["geo_enabled"].is_boolean(), "{payload}");

    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/stats/traffic-flow?hours=1",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["cells"].is_array(), "{payload}");
    assert_eq!(payload["total"], 0);

    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/error-logs?page=1&page_size=50",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["entries"].as_array().expect("entries").is_empty());
    assert!(payload["enabled"].as_bool().is_some(), "{payload}");

    let (status, payload) =
        api_json(api, Method::GET, "/api/error-logs/problems", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["problems"].as_array().expect("problems").is_empty());

    let (status, payload) = api_json(
        api,
        Method::DELETE,
        &format!("/api/muted/{id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert!(payload["entries"].as_array().expect("entries").is_empty());
    let (status, _) = api_json(
        api,
        Method::DELETE,
        &format!("/api/muted/{id}"),
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // GeoLite2 is optional and off until a license key is saved; nothing touches the network.
    let (status, payload) = api_json(api, Method::GET, "/api/system/geoip", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["geoip"]["configured"], false);
    assert_eq!(payload["geoip"]["enabled"], false);
    let (status, payload) =
        api_json(api, Method::POST, "/api/system/geoip/update", &cookie, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    let (status, payload) = api_json(
        api,
        Method::PUT,
        "/api/system/geoip",
        &cookie,
        Some(serde_json::json!({ "license_key": "bad key!" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{payload}");
    let (status, payload) = api_json(
        api,
        Method::GET,
        "/api/system/geoip/lookup?ip=203.0.113.7",
        &cookie,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{payload}");
}
