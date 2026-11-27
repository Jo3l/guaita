// SPDX-License-Identifier: GPL-3.0-only
//! App de pruebas para el plano de datos: gRPC (h2c con trailers) y upgrade con eco.
//!
//! Uso: `cargo run --example echo_app` (escucha en `ECHO_PORT`, 8093 por defecto).

use std::convert::Infallible;

use futures_util::stream;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn handle(mut req: Request<Incoming>) -> Result<Response<http_body_util::combinators::BoxBody<Bytes, Infallible>>, Infallible> {
    let is_grpc = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/grpc"));

    if is_grpc {
        let body = req.into_body().collect().await.expect("cuerpo").to_bytes();
        let mut trailers = hyper::HeaderMap::new();
        trailers.insert("grpc-status", hyper::header::HeaderValue::from_static("0"));
        trailers.insert(
            "grpc-message",
            hyper::header::HeaderValue::from_static("ok"),
        );
        let frames = stream::iter(vec![
            Ok::<_, Infallible>(Frame::data(Bytes::from(format!(
                "eco-grpc:{}",
                body.len()
            )))),
            Ok(Frame::trailers(trailers)),
        ]);
        return Ok(Response::new(StreamBody::new(frames).boxed()));
    }

    let wants_upgrade = req
        .headers()
        .get("upgrade")
        .is_some_and(|_| {
            req.headers()
                .get("connection")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.to_ascii_lowercase().contains("upgrade"))
        });
    if wants_upgrade {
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
        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("connection", "upgrade")
            .header("upgrade", "echo")
            .body(Full::new(Bytes::new()).boxed())
            .expect("101"));
    }

    Ok(Response::new(
        Full::new(Bytes::from_static(b"echo app\n")).boxed(),
    ))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("ECHO_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8093);
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    println!("echo_app escuchando en 127.0.0.1:{port}");
    loop {
        let (stream, _) = listener.accept().await?;
        tokio::spawn(async move {
            let service = service_fn(handle);
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await;
        });
    }
}
