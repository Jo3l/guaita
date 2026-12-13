// SPDX-License-Identifier: GPL-3.0-only
//! Data plane: forwards to the vhost's upstream and copies the body to the store
//! while delivering it (Tee). The body is delivered in full even if only N bytes are stored.
//!
//! Three paths:
//! - HTTP/1.1 with a keep-alive pool per origin (the normal case).
//! - gRPC: HTTP/2 with prior knowledge (h2c) and trailers.
//! - Upgrade (WebSocket or others): dedicated connection and bidirectional tunnel, because the body stops
//!   being HTTP after the 101.

use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full, StreamBody};
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper::header::{CONNECTION, HOST, HeaderValue, UPGRADE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::mpsc;

use crate::balance::{Balancer, Inflight};
use crate::flows::FlowStore;
use crate::hosts::Host;
use crate::rules::{RewriteEvent, RewritePlan, RuleStore};

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;
/// Body of outgoing requests: it is wrapped to copy what passes through (Tee).
pub type RequestBody = BoxBody<Bytes, BoxError>;
type UpstreamClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    RequestBody,
>;

/// Connections left open per origin. Without a pool, every request would pay for a TCP handshake.
const POOL_IDLE: Duration = Duration::from_secs(60);
const POOL_MAX_IDLE_PER_HOST: usize = 32;

/// Headers that are not forwarded (hop-by-hop, RFC 7230 §6.1).
const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(name))
}

/// One h1 client with a pool and another h2c only for gRPC. They share the pool configuration.
pub struct Pool {
    h1: UpstreamClient,
    h2: UpstreamClient,
}

impl Default for Pool {
    fn default() -> Self {
        Self::new()
    }
}

impl Pool {
    pub fn new() -> Self {
        // An `https://` upstream is spoken to with the system roots: the certificate is verified
        // against the target's name, just as nginx would with `proxy_ssl_verify on`.
        // The same connector serves h2c (plaintext gRPC) and ALPN on https.
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .build();
        let h1 = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(POOL_IDLE)
            .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
            .build::<_, RequestBody>(connector.clone());
        let h2 = Client::builder(TokioExecutor::new())
            .http2_only(true)
            .pool_idle_timeout(POOL_IDLE)
            .pool_max_idle_per_host(POOL_MAX_IDLE_PER_HOST)
            .build::<_, RequestBody>(connector);
        Self { h1, h2 }
    }

    fn pick(&self, host: &Host) -> &UpstreamClient {
        if host.grpc { &self.h2 } else { &self.h1 }
    }
}

fn boxed(body: Full<Bytes>) -> ProxyBody {
    BoxBody::new(body.map_err(|never| -> BoxError { match never {} }))
}

/// 502 for the client without telling it where the app lives: the address and the transport
/// error go to the log and the flow store (and from there to the panel), not to the response.
fn upstream_unavailable(uri: &str, err: &str) -> Response<ProxyBody> {
    tracing::warn!(%uri, error = err, "upstream unavailable");
    json_error(StatusCode::BAD_GATEWAY, "upstream unavailable")
}

pub fn json_error(status: StatusCode, message: &str) -> Response<ProxyBody> {
    let body = serde_json::to_vec(&json!({ "error": message })).unwrap_or_default();
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(boxed(Full::new(Bytes::from(body))))
        .expect("error response")
}

/// Header copy for capture: long values trimmed, bounded list.
fn capture_headers(headers: &hyper::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .take(60)
        .map(|(name, value)| {
            let raw = String::from_utf8_lossy(value.as_bytes()).to_string();
            let value = if raw.len() > 512 {
                format!("{}…", &raw[..512])
            } else {
                raw
            };
            (name.as_str().to_string(), value)
        })
        .collect()
}

fn host_header(upstream: &str) -> Option<HeaderValue> {
    let authority = upstream
        .split("://")
        .nth(1)
        .unwrap_or(upstream)
        .split('/')
        .next()?;
    HeaderValue::from_str(authority).ok()
}

/// Host sent upstream: the client's own, exactly like nginx's `proxy_set_header Host $host`
/// on the non-inspected path. Apps derive absolute URLs, cookie domains and the `Origin`
/// check that guards a WebSocket handshake from it, so the internal address must not leak.
/// Only a request without Host (HTTP/1.0) falls back to the target's authority.
fn forwarded_host(client: Option<&HeaderValue>, upstream: &str) -> Option<HeaderValue> {
    client.cloned().or_else(|| host_header(upstream))
}

/// An upgrade needs `Connection` and `Upgrade` intact; gRPC needs `TE: trailers`, which in
/// HTTP/2 is the only legal way to announce trailers.
fn should_forward(name: &str, upgrade: bool, grpc: bool) -> bool {
    if !is_hop_by_hop(name) {
        return true;
    }
    if upgrade && (name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("upgrade"))
    {
        return true;
    }
    grpc && name.eq_ignore_ascii_case("te")
}

fn is_upgrade(req: &Request<Incoming>) -> bool {
    let has_upgrade = req.headers().contains_key(UPGRADE);
    let connection = req
        .headers()
        .get(CONNECTION)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    has_upgrade && connection.contains("upgrade")
}

/// Upstream target for the upgrade path (the pool only speaks TCP).
enum Target {
    Tcp(String, u16),
    Unix(PathBuf),
}

fn parse_target(upstream: &str) -> Result<Target, String> {
    if let Some(path) = upstream.strip_prefix("unix:") {
        return Ok(Target::Unix(PathBuf::from(path)));
    }
    let rest = upstream
        .strip_prefix("http://")
        .or_else(|| upstream.strip_prefix("grpc://"))
        .ok_or_else(|| format!("upgrade not supported over {upstream}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok(Target::Tcp(
            host.to_string(),
            port.parse()
                .map_err(|_| format!("invalid port in {upstream}"))?,
        )),
        None => Ok(Target::Tcp(authority.to_string(), 80)),
    }
}

trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

async fn connect(target: &Target) -> Result<Box<dyn IoStream>, String> {
    match target {
        Target::Unix(path) => UnixStream::connect(path)
            .await
            .map(|stream| Box::new(stream) as Box<dyn IoStream>)
            .map_err(|err| format!("unix {}: {err}", path.display())),
        Target::Tcp(host, port) => TcpStream::connect((host.as_str(), *port))
            .await
            .map(|stream| Box::new(stream) as Box<dyn IoStream>)
            .map_err(|err| format!("tcp {host}:{port}: {err}")),
    }
}

/// Wraps the request body to copy up to `capture` bytes to the store without slowing the
/// forwarding: frames are delivered as-is.
struct TeeBody<B> {
    inner: B,
    store: Arc<FlowStore>,
    flow_id: Option<u64>,
}

impl<B> Body for TeeBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let (Some(id), Some(data)) = (this.flow_id, frame.data_ref())
        {
            this.store.append_request(id, data);
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn forward(
    pool: &Pool,
    balancer: &std::sync::Arc<Balancer>,
    vhost: &Host,
    req: Request<Incoming>,
    store: Arc<FlowStore>,
    client_ip: &str,
    rewrite: Option<RewritePlan>,
    rules: Option<Arc<RuleStore>>,
) -> Response<ProxyBody> {
    let method = req.method().clone();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let request_headers = capture_headers(req.headers());
    // With no body the request can be retried on another target, like `proxy_next_upstream` in nginx.
    let retryable = matches!(method, Method::GET | Method::HEAD | Method::OPTIONS)
        && req
            .headers()
            .get("content-length")
            .map(|value| value == "0")
            .unwrap_or(true)
        && !req.headers().contains_key("transfer-encoding");

    let targets = vhost.targets();
    if is_upgrade(&req) {
        let (index, guard) = balancer.pick(vhost, &targets, client_ip);
        let target = targets[index].url.clone();
        let uri = format!("{}{}", target.trim_end_matches('/'), path);
        let flow_id = vhost.inspect.then(|| {
            store.begin_with_client(
                &vhost.id,
                method.as_str(),
                &path,
                &target,
                request_headers,
                client_ip,
            )
        });
        let response =
            forward_upgrade(vhost, &target, req, store, client_ip, flow_id, &uri, guard).await;
        if response.status() == StatusCode::BAD_GATEWAY {
            balancer.mark_down(&vhost.id, index);
        }
        return response;
    }

    let (parts, body) = req.into_parts();

    // First attempt, with the real body (even if only N bytes are copied to the store).
    let (index, guard) = balancer.pick(vhost, &targets, client_ip);
    let target = targets[index].url.clone();
    let uri = format!("{}{}", target.trim_end_matches('/'), path);
    let flow_id = vhost.inspect.then(|| {
        store.begin_with_client(
            &vhost.id,
            method.as_str(),
            &path,
            &target,
            request_headers.clone(),
            client_ip,
        )
    });
    let out = match outgoing(
        vhost,
        &target,
        &parts,
        client_ip,
        false,
        TeeBody {
            inner: body,
            store: store.clone(),
            flow_id,
        }
        .map_err(|err| Box::new(err) as BoxError)
        .boxed(),
    ) {
        Ok(out) => out,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.clone());
            }
            return json_error(StatusCode::BAD_REQUEST, &err);
        }
    };

    match pool.pick(vhost).request(out).await {
        Ok(upstream) => {
            return relay(upstream, store, flow_id, false, Some(guard), rewrite, rules);
        }
        Err(err) => {
            drop(guard);
            balancer.mark_down(&vhost.id, index);
            if let Some(id) = flow_id {
                store.fail(id, err.to_string());
            }
            if !retryable {
                return upstream_unavailable(&uri, &err.to_string());
            }
            tracing::debug!(error = %err, target = %uri, "retrying on another target");
        }
    }

    // A single retry, only if the request has no body.
    let (index, guard) = balancer.pick(vhost, &targets, client_ip);
    let target = targets[index].url.clone();
    let uri = format!("{}{}", target.trim_end_matches('/'), path);
    let flow_id = vhost.inspect.then(|| {
        store.begin_with_client(
            &vhost.id,
            method.as_str(),
            &path,
            &target,
            request_headers,
            client_ip,
        )
    });
    let out = match outgoing(
        vhost,
        &target,
        &parts,
        client_ip,
        false,
        BoxBody::new(Empty::<Bytes>::new().map_err(|never| -> BoxError { match never {} })),
    ) {
        Ok(out) => out,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.clone());
            }
            return json_error(StatusCode::BAD_REQUEST, &err);
        }
    };

    match pool.pick(vhost).request(out).await {
        Ok(upstream) => relay(upstream, store, flow_id, false, Some(guard), rewrite, rules),
        Err(err) => {
            drop(guard);
            balancer.mark_down(&vhost.id, index);
            if let Some(id) = flow_id {
                store.fail(id, err.to_string());
            }
            upstream_unavailable(&uri, &err.to_string())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn outgoing(
    vhost: &Host,
    upstream_url: &str,
    parts: &hyper::http::request::Parts,
    client_ip: &str,
    upgrade: bool,
    body: RequestBody,
) -> Result<Request<RequestBody>, String> {
    let path = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let uri = format!("{}{}", upstream_url.trim_end_matches('/'), path);
    let mut out = Request::builder().method(parts.method.clone()).uri(uri);
    for (name, value) in &parts.headers {
        // `x-forwarded-for` is rebuilt from the peer nginx appended: copying the client's
        // chain would hand the app a prefix the client chose (spoofed IP for logs, allowlists
        // or rate limits on the app side). `forwarded` (RFC 7239) is the same claim in another
        // spelling, and Guaita does not generate it: it is dropped rather than passed on.
        if name == HOST
            || name.as_str().eq_ignore_ascii_case("x-forwarded-for")
            || name.as_str().eq_ignore_ascii_case("forwarded")
            || !should_forward(name.as_str(), upgrade, vhost.grpc)
        {
            continue;
        }
        out = out.header(name, value);
    }
    if let Some(host) = forwarded_host(parts.headers.get(HOST), upstream_url) {
        out = out.header(HOST, host);
    }
    if !client_ip.is_empty() {
        out = out.header("x-forwarded-for", client_ip);
    }
    out.body(body).map_err(|err| err.to_string())
}

/// Forwards a normal response (or an upgrade rejection) copying the body to the store.
fn relay(
    upstream: Response<Incoming>,
    store: Arc<FlowStore>,
    flow_id: Option<u64>,
    preserve_upgrade: bool,
    guard: Option<Inflight>,
    rewrite: Option<RewritePlan>,
    rules: Option<Arc<RuleStore>>,
) -> Response<ProxyBody> {
    let status = upstream.status();
    let status_code = status.as_u16();
    let headers = upstream.headers().clone();
    let response_headers = capture_headers(&headers);

    // An image only makes sense in the inspector when the capture holds all of it, so this flow
    // gets a larger body budget than the few KB a text capture needs. Decided here, with the
    // headers already in hand, and before a single byte of the body is stored.
    if let Some(id) = flow_id {
        store.set_body_capture(
            id,
            headers
                .get("content-type")
                .and_then(|value| value.to_str().ok()),
        );
    }

    // Only what makes sense is rewritten: text, uncompressed and within the limit. The rest
    // follows the usual streaming path.
    let too_big = headers
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .zip(rewrite.as_ref().map(RewritePlan::cap))
        .is_some_and(|(len, cap)| len > cap);
    let rewrite = rewrite.filter(|plan| {
        !plan.rewrites.is_empty() && !preserve_upgrade && !too_big && can_rewrite(&headers)
    });
    let rewriting = rewrite.is_some();

    let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, BoxError>>(4);
    let task_store = store.clone();
    let headers_for_task = response_headers;
    tokio::spawn(async move {
        // The request stays "in flight" while the body is being streamed.
        let _guard = guard;
        let mut body = upstream.into_body();
        let mut total: u64 = 0;
        let cap = rewrite.as_ref().map(RewritePlan::cap).unwrap_or(0);
        let mut buffered: Option<Vec<u8>> = rewrite
            .as_ref()
            .map(|_| Vec::with_capacity(cap.min(64 * 1024)));
        let mut trailers: Vec<Frame<Bytes>> = Vec::new();
        while let Some(frame) = body.frame().await {
            match frame {
                Ok(frame) => {
                    let len = frame.data_ref().map(|d| d.len()).unwrap_or(0);
                    if len > 0
                        && let Some(id) = flow_id
                        && let Some(data) = frame.data_ref()
                    {
                        task_store.append_body(id, data);
                    }
                    total += len as u64;

                    if let Some(buffer) = buffered.as_mut() {
                        match frame.data_ref() {
                            Some(data) if buffer.len() + data.len() <= cap => {
                                buffer.extend_from_slice(data);
                                continue;
                            }
                            Some(_) => {
                                // The limit is exceeded: what was buffered is delivered and
                                // streaming continues so the response is not cut off.
                                let out = std::mem::take(buffer);
                                buffered = None;
                                if !out.is_empty()
                                    && tx.send(Ok(Frame::data(Bytes::from(out)))).await.is_err()
                                {
                                    return;
                                }
                                if tx.send(Ok(frame)).await.is_err() {
                                    return;
                                }
                                continue;
                            }
                            None => {
                                // Trailers (gRPC): they are kept for after the body.
                                trailers.push(frame);
                                continue;
                            }
                        }
                    }

                    if tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Err(err) => {
                    if let Some(id) = flow_id {
                        task_store.fail(id, err.to_string());
                    }
                    let _ = tx.send(Err(Box::new(err) as BoxError)).await;
                    return;
                }
            }
        }

        if let Some(buffer) = buffered {
            let out = match rewrite.as_ref() {
                Some(plan) => apply_rewrites(plan, rules.as_deref(), status_code, buffer),
                None => buffer,
            };
            if tx.send(Ok(Frame::data(Bytes::from(out)))).await.is_err() {
                return;
            }
            for trailer in trailers {
                if tx.send(Ok(trailer)).await.is_err() {
                    return;
                }
            }
        }

        if let Some(id) = flow_id {
            task_store.finish(id, status_code, headers_for_task, total);
        }
    });

    let stream = StreamBody::new(tokio_stream::wrappers::ReceiverStream::new(rx));
    let mut response = Response::builder().status(status);
    for (name, value) in headers.iter() {
        if !preserve_upgrade && is_hop_by_hop(name.as_str()) {
            continue;
        }
        // If it is rewritten, the body may change size: hyper will chunk the response.
        if rewriting && name == "content-length" {
            continue;
        }
        response = response.header(name, value);
    }
    response
        .body(BoxBody::new(stream))
        .unwrap_or_else(|_| json_error(StatusCode::BAD_GATEWAY, "response not convertible"))
}

/// Is it worth buffering this response to rewrite it?
fn can_rewrite(headers: &hyper::HeaderMap) -> bool {
    let content_type = headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let textual = content_type.starts_with("text/")
        || content_type.contains("application/xhtml+xml")
        || content_type.contains("javascript");
    let compressed = headers
        .get("content-encoding")
        .and_then(|value| value.to_str().ok())
        .map(|value| !value.eq_ignore_ascii_case("identity"))
        .unwrap_or(false);
    textual && !compressed && !content_type.contains("text/event-stream")
}

/// Applies the rewrites that match the status and the body. Each rule counts one hit.
fn apply_rewrites(
    plan: &RewritePlan,
    rules: Option<&RuleStore>,
    status: u16,
    body: Vec<u8>,
) -> Vec<u8> {
    let mut current = body;
    for rewrite in &plan.rewrites {
        if !rewrite.statuses.is_empty() && !rewrite.statuses.contains(&status) {
            continue;
        }
        if !rewrite.find.is_match(&current) {
            continue;
        }
        if rewrite.dry_run {
            if let Some(rules) = rules {
                rules.note_rewrite(&RewriteEvent {
                    rule_id: &rewrite.rule_id,
                    host_id: &plan.host_id,
                    ip: &plan.client_ip,
                    method: &plan.method,
                    path: &plan.path,
                    status,
                    simulated: true,
                });
            }
            continue;
        }
        current = rewrite.apply(&current);
        if let Some(rules) = rules {
            rules.note_rewrite(&RewriteEvent {
                rule_id: &rewrite.rule_id,
                host_id: &plan.host_id,
                ip: &plan.client_ip,
                method: &plan.method,
                path: &plan.path,
                status,
                simulated: false,
            });
        }
    }
    current
}

/// Upgrade (WebSocket and similar): dedicated connection, hand-made handshake and byte tunnel.
#[allow(clippy::too_many_arguments)]
async fn forward_upgrade(
    vhost: &Host,
    upstream_url: &str,
    mut req: Request<Incoming>,
    store: Arc<FlowStore>,
    client_ip: &str,
    flow_id: Option<u64>,
    uri: &str,
    guard: Inflight,
) -> Response<ProxyBody> {
    let on_upgrade = hyper::upgrade::on(&mut req);
    let _guard = guard;

    let target = match parse_target(upstream_url) {
        Ok(target) => target,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.clone());
            }
            return json_error(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
    };
    let io = match connect(&target).await {
        Ok(io) => io,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.clone());
            }
            return json_error(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
    };

    let (mut sender, conn) = match hyper::client::conn::http1::handshake(TokioIo::new(io)).await {
        Ok(pair) => pair,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.to_string());
            }
            return json_error(StatusCode::BAD_GATEWAY, "upstream unavailable");
        }
    };
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            tracing::debug!(error = %err, "upgrade connection closed");
        }
    });

    let (parts, body) = req.into_parts();
    let out = match outgoing(
        vhost,
        upstream_url,
        &parts,
        client_ip,
        true,
        TeeBody {
            inner: body,
            store: store.clone(),
            flow_id,
        }
        .map_err(|err| Box::new(err) as BoxError)
        .boxed(),
    ) {
        Ok(out) => out,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.clone());
            }
            return json_error(StatusCode::BAD_REQUEST, &err);
        }
    };

    let mut upstream = match sender.send_request(out).await {
        Ok(resp) => resp,
        Err(err) => {
            if let Some(id) = flow_id {
                store.fail(id, err.to_string());
            }
            return upstream_unavailable(uri, &err.to_string());
        }
    };

    if upstream.status() != StatusCode::SWITCHING_PROTOCOLS {
        // The upstream rejected the upgrade: its response is returned as-is.
        return relay(upstream, store, flow_id, false, None, None, None);
    }

    let upstream_upgrade = hyper::upgrade::on(&mut upstream);
    if let Some(id) = flow_id {
        store.finish(id, 101, capture_headers(upstream.headers()), 0);
    }

    tokio::spawn(async move {
        match tokio::try_join!(on_upgrade, upstream_upgrade) {
            Ok((client_io, upstream_io)) => {
                let mut client = TokioIo::new(client_io);
                let mut upstream = TokioIo::new(upstream_io);
                if let Err(err) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
                    tracing::debug!(error = %err, "tunnel closed");
                }
            }
            Err(err) => tracing::debug!(error = %err, "upgrade failed"),
        }
    });

    let mut response = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS);
    for (name, value) in upstream.headers().iter() {
        response = response.header(name, value);
    }
    response
        .body(boxed(Full::new(Bytes::new())))
        .unwrap_or_else(|_| json_error(StatusCode::BAD_GATEWAY, "upgrade not convertible"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_keeps_connection_and_upgrade() {
        assert!(should_forward("connection", true, false));
        assert!(should_forward("upgrade", true, false));
        assert!(!should_forward("connection", false, false));
        assert!(!should_forward("upgrade", false, false));
        assert!(!should_forward("keep-alive", true, false));
    }

    #[test]
    fn grpc_keeps_te_but_not_connection() {
        assert!(should_forward("te", false, true));
        assert!(!should_forward("te", false, false));
        assert!(!should_forward("connection", false, true));
    }

    #[test]
    fn targets_are_parsed() {
        match parse_target("http://127.0.0.1:8092").unwrap() {
            Target::Tcp(host, port) => {
                assert_eq!(host, "127.0.0.1");
                assert_eq!(port, 8092);
            }
            Target::Unix(_) => panic!("debía ser TCP"),
        }
        match parse_target("unix:/run/app.sock").unwrap() {
            Target::Unix(path) => assert_eq!(path, PathBuf::from("/run/app.sock")),
            Target::Tcp(..) => panic!("debía ser Unix"),
        }
        match parse_target("http://app").unwrap() {
            Target::Tcp(host, port) => {
                assert_eq!(host, "app");
                assert_eq!(port, 80);
            }
            Target::Unix(_) => panic!("debía ser TCP"),
        }
    }

    #[test]
    fn https_cannot_be_tunnelled() {
        assert!(parse_target("https://app:8443").is_err());
    }

    #[test]
    fn the_client_ip_does_not_carry_what_the_client_sends() {
        // Attacker's chain on the left, the peer nginx saw on the right: the app must get
        // exactly one value, the real one, and never the spoofable prefix.
        let req = Request::builder()
            .uri("/x")
            .header("x-forwarded-for", "1.2.3.4, 9.9.9.9")
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        let body: RequestBody = Empty::<Bytes>::new()
            .map_err(|never| -> BoxError { match never {} })
            .boxed();
        let out = outgoing(
            &crate::hosts::Host::default(),
            "http://127.0.0.1:3000",
            &parts,
            "9.9.9.9",
            false,
            body,
        )
        .expect("outgoing");
        let values: Vec<&str> = out
            .headers()
            .get_all("x-forwarded-for")
            .iter()
            .map(|value| value.to_str().expect("ascii"))
            .collect();
        assert_eq!(values, vec!["9.9.9.9"], "{values:?}");
    }

    #[test]
    fn the_clients_host_reaches_the_upstream() {
        // code-server (and any app that validates the WebSocket Origin) compares Host with
        // Origin: given the upstream's internal address, the handshake is rejected with 403.
        let client = HeaderValue::from_static("vs.jo3l.com");
        assert_eq!(
            forwarded_host(Some(&client), "http://192.168.31.108:8080").unwrap(),
            "vs.jo3l.com"
        );
        // Without Host (HTTP/1.0) the target's authority is used, so the request stays valid.
        assert_eq!(
            forwarded_host(None, "http://192.168.31.108:8080").unwrap(),
            "192.168.31.108:8080"
        );
    }
}
