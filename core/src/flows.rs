// SPDX-License-Identifier: GPL-3.0-only
//! Store de flujos en memoria, con doble tope: numero de flujos y bytes capturados.
//!
//! Se guardan bytes crudos (hasta `capture` por cuerpo, petición y respuesta); la decodificación
//! se hace al leer el detalle, no en el camino caliente del proxy ni al listar. Cada cambio se
//! publica en un canal de eventos para que el panel lo siga por SSE.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::broadcast;

use crate::decode;

/// Evento para `/api/events`.
#[derive(Debug, Clone, Serialize)]
pub struct FlowEvent {
    /// `begin`, `finish` o `fail`.
    pub kind: &'static str,
    pub flow: FlowSummary,
}

/// Resumen para la tabla: sin cabeceras ni cuerpo.
#[derive(Debug, Clone, Serialize)]
pub struct FlowSummary {
    pub id: u64,
    pub host_id: String,
    /// IP del cliente (la que nginx pone en `X-Forwarded-For`).
    pub client_ip: String,
    pub method: String,
    pub path: String,
    pub upstream: String,
    pub status: Option<u16>,
    /// Milisegundos desde epoch (lo formatea el panel).
    pub started_at_ms: u64,
    pub duration_ms: Option<u64>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Bytes del cuerpo de petición conservados en memoria.
    pub request_captured: usize,
    /// Bytes del cuerpo de respuesta conservados en memoria.
    pub body_captured: usize,
    pub truncated: bool,
    pub error: Option<String>,
}

/// Detalle con cabeceras y cuerpos ya decodificados.
#[derive(Debug, Clone, Serialize)]
pub struct FlowDetail {
    #[serde(flatten)]
    pub flow: FlowSummary,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// Texto del cuerpo de petición; vacío si es binario o no se pudo decodificar.
    pub request_body: String,
    pub request_encoding: Option<String>,
    pub request_captured: usize,
    pub request_body_bytes: usize,
    pub request_binary: bool,
    pub request_body_truncated: bool,
    pub request_decode_error: Option<String>,
    /// Texto del cuerpo de respuesta; vacío si es binario o no se pudo decodificar.
    pub body: String,
    /// `Content-Encoding` que traía la respuesta (p. ej. `gzip`).
    pub body_encoding: Option<String>,
    /// Bytes de la copia antes de decodificar.
    pub body_captured: usize,
    /// Bytes del cuerpo tras decodificar.
    pub body_bytes: usize,
    pub binary: bool,
    /// La captura no contiene el cuerpo completo (por tope o por expansión).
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
    /// Copia cruda acotada del cuerpo de petición.
    request_body: Vec<u8>,
    request_bytes: u64,
    request_truncated: bool,
    /// Copia cruda acotada del cuerpo de respuesta.
    body: Vec<u8>,
    response_bytes: u64,
    truncated: bool,
    error: Option<String>,
    started: Option<Instant>,
}

impl Flow {
    fn summary(&self) -> FlowSummary {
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
            body_truncated: response.truncated || self.truncated,
            decode_error: response.error,
        }
    }
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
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
    /// Cuantos bytes de cada cuerpo se guardan.
    capture: usize,
    /// Tope de salida al decodificar un cuerpo.
    max_decode: usize,
    events: broadcast::Sender<FlowEvent>,
}

impl FlowStore {
    pub fn new(max_flows: usize, max_bytes: usize, capture: usize, max_decode: usize) -> Self {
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
            max_decode,
            events,
        }
    }

    pub fn capture_limit(&self) -> usize {
        self.capture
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

    /// Igual que [`begin`] pero guardando la IP del cliente para las estadísticas del panel.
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

    /// Copia acotada del cuerpo de petición, mientras se reenvía.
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
        let limit = self.capture;
        let mut stored = 0usize;
        if let Some(flow) = inner.flows.iter_mut().find(|f| f.id == id) {
            let room = limit.saturating_sub(flow.body.len());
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

    /// Si el presupuesto de memoria se pasa, se vacían los cuerpos de los flujos más antiguos.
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
        // Sin suscriptores el envío falla y no pasa nada: el panel puede no estar abierto.
        let _ = self.events.send(FlowEvent { kind, flow });
    }

    /// Flujos más recientes primero. `after` pagina hacia atrás: solo ids menores.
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
        // Se clona bajo el cerrojo y se decodifica fuera: una expansión de hasta 1 MiB no debe
        // frenar el proxy mientras otro flujo está escribiendo.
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

    fn store(capture: usize) -> FlowStore {
        FlowStore::new(100, 1024 * 1024, capture, 64 * 1024)
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn el_detalle_decodifica_el_cuerpo() {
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
    fn el_cuerpo_de_peticion_se_captura_y_se_corta() {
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
    fn el_cuerpo_de_peticion_comprimido_se_decodifica() {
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
    fn la_captura_se_corta_pero_el_flujo_sigue_siendo_legible() {
        let store = store(8);
        let id = store.begin("a", "GET", "/", "http://127.0.0.1:9", vec![]);
        store.append_body(id, b"0123456789abcdef");
        let detail = store.get(id).unwrap();
        assert_eq!(detail.body, "01234567");
        assert_eq!(detail.body_captured, 8);
        assert!(detail.body_truncated);
    }

    #[test]
    fn el_listado_no_lleva_cabeceras_ni_cuerpo() {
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
    fn after_pagina_hacia_atras() {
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
    fn expulsar_por_numero_libera_los_bytes_capturados() {
        let store = FlowStore::new(2, 1024 * 1024, 4096, 64 * 1024);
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
