// SPDX-License-Identifier: GPL-3.0-only
//! Pruebas del plano de datos completo: cliente -> core -> upstream de prueba.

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

use guaita::hosts::Host;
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
    }
}

/// Arranca plano de datos y API en puertos efímeros.
async fn start_core(hosts: Vec<Host>) -> (SocketAddr, SocketAddr, Arc<App>, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("temporal");
    let hosts_path = dir.path().join("hosts.json");
    std::fs::write(
        &hosts_path,
        serde_json::to_vec(&serde_json::json!({ "hosts": hosts })).expect("json"),
    )
    .expect("hosts.json");

    let config = Config {
        api_addr: "127.0.0.1:0".to_string(),
        sock_path: dir.path().join("guaita.sock"),
        admin_port: 0,
        hosts_port: 0,
        panel_port: 0,
        hosts_path,
        conf_path: dir.path().join("nginx.conf"),
        auth_path: dir.path().join("auth.json"),
        network_path: dir.path().join("network.json"),
        history_dir: dir.path().join("history"),
        certs_dir: dir.path().join("certs"),
        acme_dir: dir.path().join("acme"),
        acme_directory: "http://127.0.0.1:14000/dir".to_string(),
        acme_ca: None,
        https_port: 8443,
        public_url: None,
        capture: 64 * 1024,
        max_flows: 100,
        max_bytes: 8 * 1024 * 1024,
        max_decode: 1024 * 1024,
    };
    let app = App::create(&config);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let api_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind api");
    let api = api_listener.local_addr().expect("addr api");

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

/// Upstream HTTP/1.1 que cuenta conexiones aceptadas.
async fn upstream_h1(count: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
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

/// Upstream mínimo que responde con su propio nombre: sirve para ver a quién fue la petición.
async fn upstream_named(tag: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upstream");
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

#[tokio::test]
async fn el_login_exige_el_correo_correcto() {
    let (_addr, api, _app, _dir) = start_core(vec![]).await;
    setup_session(api, "clave-de-prueba-1234").await;

    let (mut sender, conn) = hyper::client::conn::http1::handshake::<_, Full<Bytes>>(
        TokioIo::new(
            tokio::net::TcpStream::connect(api)
                .await
                .expect("conexión api"),
        ),
    )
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
    let resp = sender.send_request(req).await.expect("respuesta login");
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
            .expect("peticion");
        let resp = sender.send_request(req).await.expect("respuesta");
        let body = resp.into_body().collect().await.expect("cuerpo").to_bytes();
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
            .expect("peticion");
        let resp = sender.send_request(req).await.expect("respuesta");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.expect("cuerpo").to_bytes();
        assert_eq!(&body[..], b"ok");
    }

    // El pool del core reutiliza la conexión: el upstream solo vio el accept inicial.
    assert_eq!(count.load(Ordering::SeqCst), 1);
}

/// Upstream h2c que responde un frame de datos y otro de trailers (como gRPC).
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
                    let body = req.into_body().collect().await.expect("cuerpo").to_bytes();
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
        .expect("peticion");
    let resp = sender.send_request(req).await.expect("respuesta");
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

/// Upstream HTTP/1.1 que acepta el upgrade y hace eco de los bytes.
async fn upstream_upgrade() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind upgrade");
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
    stream.write_all(request.as_bytes()).await.expect("envio");

    let mut buf = [0u8; 4096];
    let mut head = Vec::new();
    loop {
        let n = stream.read(&mut buf).await.expect("lectura");
        assert!(n > 0, "conexión cerrada antes del 101");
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
        stream.write_all(&message).await.expect("envio tunel");
        let mut echo = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut echo))
            .await
            .expect("timeout del tunel")
            .expect("eco");
        assert_eq!(echo, message);
    }
}

/// Crea la cuenta del panel y devuelve la cookie de sesión.
async fn setup_session(api: SocketAddr, password: &str) -> String {
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let payload = serde_json::json!({ "email": "test@ejemplo.com", "password": password }).to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{api}/api/auth/setup"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("setup");
    let resp = sender.send_request(req).await.expect("respuesta setup");
    assert_eq!(resp.status(), StatusCode::OK, "setup falló");
    let cookie = resp
        .headers()
        .get("set-cookie")
        .expect("set-cookie")
        .to_str()
        .expect("cookie")
        .to_string();
    cookie.split(';').next().expect("valor").to_string()
}

/// Petición JSON a la API con la cookie de sesión.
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
        .expect("peticion");
    let resp = sender.send_request(request).await.expect("respuesta");
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("cuerpo").to_bytes();
    let value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, value)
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

    let (status, history) = api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let entries = history["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["version"], 2);
    assert_eq!(entries[0]["action"], "save");
    assert_eq!(entries[0]["author"], "test@ejemplo.com");
    assert_eq!(entries[1]["action"], "create");

    // La versión 1 tiene el snippet vacío.
    let (status, entry) = api_json(api, Method::GET, "/api/hosts/nuevo/history/1", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(entry["host"]["snippet"], "");

    // Volver a la 1 deshace el snippet.
    let (status, payload) =
        api_json(api, Method::POST, "/api/hosts/nuevo/rollback/1", &cookie, None).await;
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(payload["restored"], 1);

    let (_, hosts) = api_json(api, Method::GET, "/api/hosts", &cookie, None).await;
    let nuevo = hosts["hosts"]
        .as_array()
        .expect("hosts")
        .iter()
        .find(|host| host["id"] == "nuevo")
        .expect("host nuevo");
    assert_eq!(nuevo["snippet"], "");

    let (_, history) = api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
    let entries = history["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0]["action"], "rollback");

    // Una versión que no existe no rompe nada.
    let (status, _) = api_json(api, Method::POST, "/api/hosts/nuevo/rollback/99", &cookie, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Al borrar el host, su historial desaparece con él.
    let (status, _) = api_json(api, Method::DELETE, "/api/hosts/nuevo", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, history) = api_json(api, Method::GET, "/api/hosts/nuevo/history", &cookie, None).await;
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
    assert!(cert.exists() && key.exists(), "faltan los PEM");
    let pem = std::fs::read_to_string(&cert).unwrap();
    assert!(pem.contains("BEGIN CERTIFICATE"));

    // La info del certificado sale del propio PEM.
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

    // Un PEM que no lo es se rechaza sin tocar el certificado bueno.
    let (status, _) = api_json(
        api,
        Method::PUT,
        "/api/hosts/seguro/certificate",
        &cookie,
        Some(serde_json::json!({ "cert": "basura", "key": "basura" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(std::fs::read_to_string(&cert).unwrap().contains("BEGIN CERTIFICATE"));

    // Al borrar el host se va el certificado.
    let (status, _) = api_json(api, Method::DELETE, "/api/hosts/seguro", &cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!cert.exists());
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

    // /bin/false simula un binario que rechaza todos los vhosts.
    let (status, result) = api_json(
        api,
        Method::POST,
        "/api/nginx/preflight",
        &cookie,
        Some(serde_json::json!({ "binary": "/bin/false" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["checked"], 1);
    let failures = result["failures"].as_array().expect("failures");
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["host_id"], "app");
    assert!(!failures[0]["error"].as_str().unwrap_or("").is_empty());

    // /bin/true los acepta todos.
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

    // Nada de binarios con argumentos ni rutas relativas raras.
    let (status, _) = api_json(
        api,
        Method::POST,
        "/api/nginx/preflight",
        &cookie,
        Some(serde_json::json!({ "binary": "sh -c id" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // La configuración viva no se ha tocado.
    let (_, after) = api_json(api, Method::GET, "/api/nginx/status", &cookie, None).await;
    assert_eq!(after["generation"], generation);
}

#[tokio::test]
async fn la_api_exige_sesion() {
    let count = Arc::new(AtomicUsize::new(0));
    let upstream = upstream_h1(count).await;
    let (_addr, api, _app, _dir) =
        start_core(vec![host("app", &format!("http://{upstream}"), false)]).await;

    // Sin cookie: 401.
    let stream = TcpStream::connect(api).await.expect("api");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("handshake api");
    tokio::spawn(conn);
    let req = Request::builder()
        .uri(format!("http://{api}/api/hosts"))
        .body(Full::new(Bytes::new()))
        .expect("peticion");
    let resp = sender.send_request(req).await.expect("respuesta");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Con sesión: 200.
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
        .expect("peticion");
    let resp = sender.send_request(req).await.expect("respuesta");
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
    let resp = sender.send_request(req).await.expect("respuesta login");
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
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
        .expect("peticion");
    let resp = sender.send_request(req).await.expect("respuesta");
    assert_eq!(resp.status(), StatusCode::OK);
    let _ = resp.into_body().collect().await.expect("cuerpo");

    let (flows, _) = app.flows().list(10, None, None);
    let id = flows[0].id;
    assert_eq!(flows[0].request_bytes, 17);
    let detail = app.flows().get(id).expect("detalle");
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
        .expect("peticion sse");

    let mut received = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = sse.read(&mut buf).await.expect("cabeceras sse");
        assert!(n > 0, "la API cerró el stream");
        received.extend_from_slice(&buf[..n]);
        if received.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = String::from_utf8_lossy(&received).to_lowercase();
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(head.contains("text/event-stream"), "{head}");

    // Una petición normal por el plano de datos debe generar begin + finish.
    let mut front = TcpStream::connect(addr).await.expect("front");
    front
        .write_all(b"GET /x HTTP/1.1\r\nHost: app.local\r\nX-Host-Id: app\r\nConnection: close\r\n\r\n")
        .await
        .expect("peticion");
    let mut _drain = Vec::new();
    let _ = front.read_to_end(&mut _drain).await;

    let mut events = String::from_utf8_lossy(&received).to_string();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !(events.contains("event: begin") && events.contains("event: finish")) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "sin eventos SSE: {events}"
        );
        let n = sse.read(&mut buf).await.expect("evento sse");
        assert!(n > 0, "stream cerrado: {events}");
        events.push_str(&String::from_utf8_lossy(&buf[..n]));
    }
    assert!(events.contains("\"host_id\":\"app\""), "{events}");
}
