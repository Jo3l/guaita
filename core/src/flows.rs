// SPDX-License-Identifier: GPL-3.0-only
//! In-memory flow store, with a double limit: number of flows and captured bytes.
//!
//! Raw bytes are stored (up to `capture` per body, request and response); decoding happens when
//! reading the detail, not on the proxy's hot path or when listing. Every change is published on
//! an event channel so the panel can follow it over SSE.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::broadcast;

use crate::decode;

/// Event for `/api/events`.
#[derive(Debug, Clone, Serialize)]
pub struct FlowEvent {
    /// `begin`, `finish` or `fail`.
    pub kind: &'static str,
    pub flow: FlowSummary,
}

/// Summary for the table: no headers or body.
#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    pub id: u64,
    pub host_id: String,
    /// Client IP (the one nginx sets in `X-Forwarded-For`).
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub upstream: String,
    pub status: Option<u16>,
    /// Milliseconds since epoch (formatted by the panel).
    pub started_at_ms: u64,
    pub duration_ms: Option<u64>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Resource type the panel filters by: `doc`, `css`, `js`, `img`, `font`, `media`, `fetch`,
    /// `ws` or `other` (Chrome's Network panel names, so the filter reads the same).
    pub kind: &'static str,
    /// MIME type the response carried, for the Type column.
    pub content_type: Option<String>,
    /// Bytes of the request body kept in memory.
    pub request_captured: usize,
    /// Bytes of the response body kept in memory.
    pub body_captured: usize,
    pub truncated: bool,
    pub error: Option<String>,
}

/// Detail with headers and bodies already decoded.
#[derive(Debug, Clone, Serialize)]
pub struct FlowDetail {
    #[serde(flatten)]
    pub flow: FlowSummary,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// Request body text; empty if binary or it could not be decoded.
    pub request_body: String,
    pub request_encoding: Option<String>,
    pub request_captured: usize,
    pub request_body_bytes: usize,
    pub request_binary: bool,
    pub request_body_truncated: bool,
    pub request_decode_error: Option<String>,
    /// Response body text; empty if binary or it could not be decoded.
    pub body: String,
    /// `Content-Encoding` the response carried (e.g. `gzip`).
    pub body_encoding: Option<String>,
    /// Bytes of the copy before decoding.
    pub body_captured: usize,
    /// Body bytes after decoding.
    pub body_bytes: usize,
    pub binary: bool,
    /// Base64 of the decoded bytes when the body is binary and fits the inline cap: it is what
    /// the panel draws for an image. `None` for text, for an empty body and for anything larger,
    /// because a detail response is not a file download.
    pub body_b64: Option<String>,
    /// The capture does not hold the full body (due to the limit or expansion).
    pub body_truncated: bool,
    pub decode_error: Option<String>,
}

#[derive(Debug, Clone)]
struct Flow {
    id: u64,
    host_id: String,
    client_ip: String,
    method: String,
    path: String,
    upstream: String,
    status: Option<u16>,
    started_at_ms: u64,
    duration_ms: Option<u64>,
    request_headers: Vec<(String, String)>,
    response_headers: Vec<(String, String)>,
    /// Bounded raw copy of the request body.
    request_body: Vec<u8>,
    request_bytes: u64,
    request_truncated: bool,
    /// Bounded raw copy of the response body.
    body: Vec<u8>,
    /// How much of the response body this flow may keep. The store's default is a few KB, which
    /// is plenty for text; an image needs the whole file to be drawn, so the limit is raised for
    /// those once the response headers are known.
    body_capture: usize,
    response_bytes: u64,
    truncated: bool,
    error: Option<String>,
    started: Option<Instant>,
}

impl Flow {
    fn summary(&self) -> FlowSummary {
        let content_type = header_value(&self.response_headers, "content-type");
        FlowSummary {
            id: self.id,
            host_id: self.host_id.clone(),
            client_ip: self.client_ip.clone(),
            method: self.method.clone(),
            path: self.path.clone(),
            upstream: self.upstream.clone(),
            status: self.status,
            started_at_ms: self.started_at_ms,
            duration_ms: self.duration_ms,
            request_bytes: self.request_bytes,
            response_bytes: self.response_bytes,
            kind: resource_kind(self.status, content_type.as_deref()),
            content_type,
            request_captured: self.request_body.len(),
            body_captured: self.body.len(),
            truncated: self.truncated,
            error: self.error.clone(),
        }
    }

    fn detail(&self, max_decode: usize) -> FlowDetail {
        let response_encoding = header_value(&self.response_headers, "content-encoding");
        let response = decode::decode(
            &self.body,
            response_encoding.as_deref(),
            self.truncated,
            max_decode,
        );
        let request_encoding = header_value(&self.request_headers, "content-encoding");
        let request = decode::decode(
            &self.request_body,
            request_encoding.as_deref(),
            self.request_truncated,
            max_decode,
        );
        // A cut image cannot be drawn: better to say so in the panel than to send a broken file.
        let body_b64 = if self.truncated || response.truncated {
            None
        } else {
            inline_binary(&response)
        };
        FlowDetail {
            flow: self.summary(),
            request_headers: self.request_headers.clone(),
            response_headers: self.response_headers.clone(),
            request_body: request.text,
            request_encoding,
            request_captured: self.request_body.len(),
            request_body_bytes: request.bytes,
            request_binary: request.binary,
            request_body_truncated: request.truncated || self.request_truncated,
            request_decode_error: request.error,
            body: response.text,
            body_encoding: response_encoding,
            body_captured: self.body.len(),
            body_bytes: response.bytes,
            binary: response.binary,
            body_b64,
            body_truncated: response.truncated || self.truncated,
            decode_error: response.error,
        }
    }
}

/// Largest binary body that travels inline in a detail response. An image the panel draws is
/// worth a few hundred KB; a stray download is not worth megabytes of JSON on every open.
const MAX_INLINE_BINARY: usize = 512 * 1024;

fn inline_binary(decoded: &decode::Decoded) -> Option<String> {
    if !decoded.binary || decoded.data.is_empty() || decoded.data.len() > MAX_INLINE_BINARY {
        return None;
    }
    Some(base64_encode(&decoded.data))
}

/// Standard base64 with padding. Hand-rolled for the same reason as the tunnel's decoder: one
/// small function is cheaper than a dependency, and only the image preview reaches it.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(triple >> 18) as usize & 63] as char);
        out.push(ALPHABET[(triple >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(triple >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[triple as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

/// Chrome's Network panel resource types, read from the response: the panel filters by them, so a
/// CSS file, an image and a `fetch()` are told apart without parsing the path.
fn resource_kind(status: Option<u16>, content_type: Option<&str>) -> &'static str {
    if status == Some(101) {
        return "ws";
    }
    let Some(content_type) = content_type else {
        return "other";
    };
    let value = content_type.to_ascii_lowercase();
    if value.starts_with("text/html") || value.starts_with("application/xhtml") {
        "doc"
    } else if value.starts_with("text/css") {
        "css"
    } else if value.contains("javascript") || value.contains("ecmascript") {
        "js"
    } else if value.starts_with("image/") {
        "img"
    } else if value.starts_with("font/") || value.contains("woff") || value.contains("font-") {
        "font"
    } else if value.starts_with("video/") || value.starts_with("audio/") {
        "media"
    } else if value.contains("json") || value.starts_with("text/event-stream") {
        "fetch"
    } else {
        "other"
    }
}

#[derive(Debug)]
struct Inner {
    flows: VecDeque<Flow>,
    captured_bytes: usize,
}

pub struct FlowStore {
    inner: Mutex<Inner>,
    next_id: AtomicU64,
    max_flows: usize,
    max_bytes: usize,
    /// How many bytes of each body are stored.
    capture: usize,
    /// How many bytes of an image response are stored: enough to draw it, which a text-sized
    /// capture never is.
    image_capture: usize,
    /// Output limit when decoding a body.
    max_decode: usize,
    events: broadcast::Sender<FlowEvent>,
}

impl FlowStore {
    pub fn new(
        max_flows: usize,
        max_bytes: usize,
        capture: usize,
        image_capture: usize,
        max_decode: usize,
    ) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            inner: Mutex::new(Inner {
                flows: VecDeque::new(),
                captured_bytes: 0,
            }),
            next_id: AtomicU64::new(1),
            max_flows,
            max_bytes,
            capture,
            image_capture,
            max_decode,
            events,
        }
    }

    pub fn capture_limit(&self) -> usize {
        self.capture
    }

    pub fn image_capture_limit(&self) -> usize {
        self.image_capture
    }

    /// An image is captured whole (up to the image cap) so the panel can draw it; everything else
    /// keeps the small text capture. Called once the response headers arrive, before the body.
    pub fn set_body_capture(&self, id: u64, content_type: Option<&str>) {
        let Some(content_type) = content_type else {
            return;
        };
        if !content_type
            .trim()
            .to_ascii_lowercase()
            .starts_with("image/")
        {
            return;
        }
        let limit = self.image_capture.max(self.capture);
        let mut inner = self.inner.lock().unwrap();
        if let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) {
            flow.body_capture = limit;
        }
    }

    pub fn decode_limit(&self) -> usize {
        self.max_decode
    }

    pub fn subscribe(&self) -> broadcast::Receiver<FlowEvent> {
        self.events.subscribe()
    }

    pub fn begin(
        &self,
        host_id: &str,
        method: &str,
        path: &str,
        upstream: &str,
        headers: Vec<(String, String)>,
    ) -> u64 {
        self.begin_with_client(host_id, method, path, upstream, headers, "")
    }

    /// Same as [`begin`] but keeping the client IP for the panel's statistics.
    pub fn begin_with_client(
        &self,
        host_id: &str,
        method: &str,
        path: &str,
        upstream: &str,
        headers: Vec<(String, String)>,
        client_ip: &str,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let flow = Flow {
            id,
            host_id: host_id.to_string(),
            client_ip: client_ip.to_string(),
            method: method.to_string(),
            path: path.to_string(),
            upstream: upstream.to_string(),
            status: None,
            started_at_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or_default(),
            duration_ms: None,
            request_headers: headers,
            response_headers: Vec::new(),
            request_body: Vec::new(),
            request_bytes: 0,
            request_truncated: false,
            body: Vec::new(),
            body_capture: self.capture,
            response_bytes: 0,
            truncated: false,
            error: None,
            started: Some(Instant::now()),
        };

        let summary = flow.summary();
        {
            let mut inner = self.inner.lock().unwrap();
            inner.flows.push_back(flow);
            while inner.flows.len() > self.max_flows {
                if let Some(evicted) = inner.flows.pop_front() {
                    inner.captured_bytes = inner
                        .captured_bytes
                        .saturating_sub(evicted.body.len() + evicted.request_body.len());
                }
            }
        }
        self.publish("begin", summary);
        id
    }

    /// Bounded copy of the request body, while it is forwarded.
    pub fn append_request(&self, id: u64, chunk: &[u8]) {
        let mut inner = self.inner.lock().unwrap();
        let limit = self.capture;
        let mut stored = 0usize;
        if let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) {
            flow.request_bytes += chunk.len() as u64;
            let room = limit.saturating_sub(flow.request_body.len());
            if room > 0 {
                let take = room.min(chunk.len());
                flow.request_body.extend_from_slice(&chunk[..take]);
                stored = take;
            }
            if chunk.len() > room {
                flow.request_truncated = true;
            }
        }
        inner.captured_bytes += stored;
        self.enforce_budget(&mut inner);
    }

    pub fn append_body(&self, id: u64, chunk: &[u8]) {
        let mut inner = self.inner.lock().unwrap();
        let mut stored = 0usize;
        if let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) {
            let room = flow.body_capture.saturating_sub(flow.body.len());
            if room > 0 {
                let take = room.min(chunk.len());
                flow.body.extend_from_slice(&chunk[..take]);
                stored = take;
            }
            if chunk.len() > room {
                flow.truncated = true;
            }
        }
        inner.captured_bytes += stored;
        self.enforce_budget(&mut inner);
    }

    /// If the memory budget is exceeded, the bodies of the oldest flows are emptied.
    fn enforce_budget(&self, inner: &mut Inner) {
        while inner.captured_bytes > self.max_bytes {
            let Some(oldest) = inner.flows.front_mut() else {
                break;
            };
            let freed = oldest.body.len() + oldest.request_body.len();
            if freed == 0 {
                break;
            }
            oldest.body = Vec::new();
            oldest.request_body = Vec::new();
            oldest.body.shrink_to_fit();
            oldest.request_body.shrink_to_fit();
            oldest.truncated = true;
            oldest.request_truncated = true;
            inner.captured_bytes = inner.captured_bytes.saturating_sub(freed);
        }
    }

    pub fn finish(
        &self,
        id: u64,
        status: u16,
        headers: Vec<(String, String)>,
        response_bytes: u64,
    ) {
        let summary = {
            let mut inner = self.inner.lock().unwrap();
            let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) else {
                return;
            };
            flow.status = Some(status);
            flow.response_headers = headers;
            flow.response_bytes = response_bytes;
            flow.duration_ms = flow.started.map(|t| t.elapsed().as_millis() as u64);
            flow.summary()
        };
        self.publish("finish", summary);
    }

    pub fn fail(&self, id: u64, message: impl Into<String>) {
        let summary = {
            let mut inner = self.inner.lock().unwrap();
            let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) else {
                return;
            };
            flow.error = Some(message.into());
            flow.duration_ms = flow.started.map(|t| t.elapsed().as_millis() as u64);
            flow.summary()
        };
        self.publish("fail", summary);
    }

    fn publish(&self, kind: &'static str, flow: FlowSummary) {
        // Without subscribers the send fails and nothing happens: the panel may not be open.
        let _ = self.events.send(FlowEvent { kind, flow });
    }

    /// Most recent flows first. `after` pages backwards: only lower ids.
    pub fn list(
        &self,
        limit: usize,
        host_id: Option<&str>,
        after: Option<u64>,
    ) -> (Vec<FlowSummary>, usize) {
        let inner = self.inner.lock().unwrap();
        let matching: Vec<&Flow> = inner
            .flows
            .iter()
            .rev()
            .filter(|f| host_id.is_none_or(|h| f.host_id == h))
            .filter(|f| after.is_none_or(|a| f.id < a))
            .collect();
        let total = matching.len();
        let flows = matching
            .into_iter()
            .take(limit)
            .map(Flow::summary)
            .collect();
        (flows, total)
    }

    pub fn get(&self, id: u64) -> Option<FlowDetail> {
        // It is cloned under the lock and decoded outside: an expansion of up to 1 MiB must not
        // slow the proxy while another flow is writing.
        let flow = {
            let inner = self.inner.lock().unwrap();
            inner.flows.iter().find(|f| f.id == id).cloned()
        };
        Some(flow?.detail(self.max_decode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resource_kind_follows_the_response() {
        assert_eq!(
            resource_kind(Some(200), Some("text/html; charset=utf-8")),
            "doc"
        );
        assert_eq!(resource_kind(Some(200), Some("text/css")), "css");
        assert_eq!(
            resource_kind(Some(200), Some("application/javascript")),
            "js"
        );
        assert_eq!(resource_kind(Some(200), Some("image/svg+xml")), "img");
        assert_eq!(resource_kind(Some(200), Some("font/woff2")), "font");
        assert_eq!(resource_kind(Some(200), Some("video/mp4")), "media");
        assert_eq!(resource_kind(Some(200), Some("application/json")), "fetch");
        assert_eq!(resource_kind(Some(101), Some("text/html")), "ws");
        assert_eq!(resource_kind(Some(200), None), "other");
        assert_eq!(resource_kind(None, None), "other");
    }

    #[test]
    fn a_finished_flow_reports_its_kind() {
        let store = store(64);
        let id = store.begin("a", "GET", "/app.css", "http://127.0.0.1:9", vec![]);
        assert_eq!(store.list(10, None, None).0[0].kind, "other");
        store.finish(
            id,
            200,
            vec![("Content-Type".into(), "text/css".into())],
            10,
        );
        let summary = &store.list(10, None, None).0[0];
        assert_eq!(summary.kind, "css");
        assert_eq!(summary.content_type.as_deref(), Some("text/css"));
    }

    fn store(capture: usize) -> FlowStore {
        FlowStore::new(100, 1024 * 1024, capture, capture, 64 * 1024)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn the_detail_decodes_the_body() {
        let store = store(4096);
        let id = store.begin("a", "GET", "/", "http://127.0.0.1:9", vec![]);
        let body = gzip(b"respuesta comprimida");
        store.append_body(id, &body);
        store.finish(
            id,
            200,
            vec![("content-encoding".into(), "gzip".into())],
            body.len() as u64,
        );
        let detail = store.get(id).unwrap();
        assert_eq!(detail.body, "respuesta comprimida");
        assert_eq!(detail.body_encoding.as_deref(), Some("gzip"));
        assert!(!detail.binary && !detail.body_truncated);
    }

    #[test]
    fn base64_matches_the_reference_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn an_image_is_kept_whole_and_travels_as_base64() {
        // Text keeps the tiny capture; an image raises it, or the panel would draw a fragment.
        let store = FlowStore::new(10, 1024 * 1024, 8, 4096, 64 * 1024);
        let id = store.begin("a", "GET", "/logo.png", "http://127.0.0.1:9", vec![]);
        store.set_body_capture(id, Some("text/plain; charset=utf-8"));
        store.append_body(id, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let text = store.get(id).unwrap();
        assert_eq!(text.body_captured, 8);

        let id = store.begin("a", "GET", "/logo.png", "http://127.0.0.1:9", vec![]);
        store.set_body_capture(id, Some("image/png"));
        store.append_body(
            id,
            &[
                0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x01, 0x02, 0x03, 0x04,
            ],
        );
        store.finish(
            id,
            200,
            vec![("content-type".into(), "image/png".into())],
            0,
        );
        let detail = store.get(id).unwrap();
        assert!(detail.binary);
        assert_eq!(detail.body_captured, 12);
        assert!(!detail.body_truncated);
        assert_eq!(detail.body_b64.as_deref(), Some("iVBORw0KGgoBAgME"));
    }

    #[test]
    fn a_cut_image_does_not_travel_as_base64() {
        // Half a PNG cannot be drawn: the panel says so instead of receiving a broken file.
        let store = FlowStore::new(10, 1024 * 1024, 8, 16, 64 * 1024);
        let id = store.begin("a", "GET", "/big.png", "http://127.0.0.1:9", vec![]);
        store.set_body_capture(id, Some("image/png"));
        store.append_body(id, &[7u8; 40]);
        store.finish(
            id,
            200,
            vec![("content-type".into(), "image/png".into())],
            40,
        );
        let detail = store.get(id).unwrap();
        assert!(detail.binary);
        assert!(detail.body_truncated);
        assert_eq!(detail.body_captured, 16);
        assert!(detail.body_b64.is_none());
    }

    #[test]
    fn a_text_body_does_not_carry_base64() {
        let store = store(64);
        let id = store.begin("a", "GET", "/app.js", "http://127.0.0.1:9", vec![]);
        store.append_body(id, b"const a = 1;");
        store.finish(
            id,
            200,
            vec![("content-type".into(), "text/javascript".into())],
            13,
        );
        let detail = store.get(id).unwrap();
        assert!(!detail.binary);
        assert!(detail.body_b64.is_none());
        assert_eq!(detail.body, "const a = 1;");
    }

    #[test]
    fn the_request_body_is_captured_and_truncated() {
        let store = store(8);
        let id = store.begin("a", "POST", "/", "http://127.0.0.1:9", vec![]);
        store.append_request(id, b"0123456789abcdef");
        store.finish(id, 200, vec![], 0);
        let detail = store.get(id).unwrap();
        assert_eq!(detail.request_body, "01234567");
        assert_eq!(detail.request_body_bytes, 8);
        assert_eq!(detail.flow.request_bytes, 16);
        assert!(detail.request_body_truncated);
    }

    #[test]
    fn a_compressed_request_body_is_decoded() {
        let store = store(4096);
        let id = store.begin(
            "a",
            "POST",
            "/",
            "http://127.0.0.1:9",
            vec![("content-encoding".into(), "gzip".into())],
        );
        store.append_request(id, &gzip(b"entrada comprimida"));
        store.finish(id, 200, vec![], 0);
        let detail = store.get(id).unwrap();
        assert_eq!(detail.request_body, "entrada comprimida");
    }

    #[test]
    fn the_capture_is_truncated_but_the_flow_stays_readable() {
        let store = store(8);
        let id = store.begin("a", "GET", "/", "http://127.0.0.1:9", vec![]);
        store.append_body(id, b"0123456789abcdef");
        let detail = store.get(id).unwrap();
        assert_eq!(detail.body, "01234567");
        assert_eq!(detail.body_captured, 8);
        assert!(detail.body_truncated);
    }

    #[test]
    fn the_listing_carries_no_headers_or_body() {
        let store = store(4096);
        let id = store.begin("a", "GET", "/x", "http://127.0.0.1:9", vec![]);
        store.append_body(id, b"cuerpo");
        store.finish(id, 200, vec![], 6);
        let (flows, total) = store.list(10, None, None);
        assert_eq!(total, 1);
        let json = serde_json::to_string(&flows[0]).unwrap();
        assert!(!json.contains("cuerpo"));
        assert!(json.contains("\"body_captured\":6"));
    }

    #[test]
    fn after_cursor_pages_backwards() {
        let store = store(4096);
        for _ in 0..5 {
            let id = store.begin("a", "GET", "/", "http://127.0.0.1:9", vec![]);
            store.finish(id, 200, vec![], 0);
        }
        let (first, total) = store.list(2, None, None);
        assert_eq!(total, 5);
        assert_eq!(first.iter().map(|f| f.id).collect::<Vec<_>>(), vec![5, 4]);

        let (second, _) = store.list(2, None, Some(4));
        assert_eq!(second.iter().map(|f| f.id).collect::<Vec<_>>(), vec![3, 2]);

        let (third, _) = store.list(2, None, Some(2));
        assert_eq!(third.iter().map(|f| f.id).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn evicting_by_count_frees_the_captured_bytes() {
        let store = FlowStore::new(2, 1024 * 1024, 4096, 4096, 64 * 1024);
        for _ in 0..3 {
            let id = store.begin("a", "GET", "/", "http://127.0.0.1:9", vec![]);
            store.append_body(id, b"1234567890");
            store.append_request(id, b"12345");
            store.finish(id, 200, vec![], 10);
        }
        let inner = store.inner.lock().unwrap();
        assert_eq!(inner.flows.len(), 2);
        assert_eq!(inner.captured_bytes, 30);
    }

    #[tokio::test]
    async fn los_cambios_se_publican() {
        let store = store(4096);
        let mut rx = store.subscribe();
        let id = store.begin("a", "GET", "/x", "http://127.0.0.1:9", vec![]);
        let event = rx.recv().await.unwrap();
        assert_eq!(event.kind, "begin");
        assert_eq!(event.flow.id, id);

        store.append_body(id, b"hola");
        store.finish(id, 201, vec![], 4);
        let event = rx.recv().await.unwrap();
        assert_eq!(event.kind, "finish");
        assert_eq!(event.flow.status, Some(201));
        assert_eq!(event.flow.body_captured, 4);
    }
}
