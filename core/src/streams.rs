// SPDX-License-Identifier: GPL-3.0-only
//! Proxies de capa 4: TCP y UDP, sin mirar el HTTP.
//!
//! nginx los sirve desde el bloque `stream{}` del mismo `nginx.conf` que los vhosts: comparten
//! `nginx -t` y recarga, así que un cambio roto no puede dejar el plano L4 y el L7 en desacuerdo.
//! Aquí solo vive el modelo; el texto lo escribe `nginx.rs`.
//!
//! Un proxy es un puerto de escucha y una lista de destinos `host:puerto`. Sin inspección posible:
//! el core no ve estos bytes, de modo que las reglas, los flujos y los bans no aplican.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

pub const MAX_STREAMS: usize = 100;
pub const MAX_TARGETS: usize = 16;
const MAX_NAME: usize = 64;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Protocolo del puerto de escucha.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamProtocol {
    #[default]
    Tcp,
    Udp,
}

impl StreamProtocol {
    pub fn label(self) -> &'static str {
        match self {
            StreamProtocol::Tcp => "TCP",
            StreamProtocol::Udp => "UDP",
        }
    }
}

/// Reparto entre destinos. El `ip_hash` de HTTP no tiene sentido sin cabeceras.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamBalance {
    #[default]
    RoundRobin,
    LeastConn,
}

/// Un proxy de capa 4.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StreamProxy {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Puerto de escucha; tiene que ser único dentro de su protocolo.
    pub listen_port: u16,
    #[serde(default)]
    pub protocol: StreamProtocol,
    /// `host:puerto`. Uno solo va directo; varios pasan por un `upstream`.
    #[serde(default)]
    pub targets: Vec<String>,
    #[serde(default)]
    pub balance: StreamBalance,
    /// Manda `PROXY protocol` al backend (lo esperan HAProxy, algunos SMTP…).
    #[serde(default)]
    pub proxy_protocol: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub created_at_ms: u64,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
struct StreamFile {
    #[serde(default)]
    streams: Vec<StreamProxy>,
}

pub struct StreamStore {
    path: PathBuf,
    streams: Mutex<Vec<StreamProxy>>,
}

impl StreamStore {
    pub fn load(path: &Path) -> Self {
        let streams = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<StreamFile>(&raw).ok())
            .map(|file| file.streams)
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            streams: Mutex::new(streams),
        }
    }

    pub fn list(&self) -> Vec<StreamProxy> {
        let mut streams = self.streams.lock().unwrap().clone();
        streams.sort_by(|a, b| {
            a.protocol
                .label()
                .cmp(b.protocol.label())
                .then(a.listen_port.cmp(&b.listen_port))
        });
        streams
    }

    /// Solo los activos, que son los que nginx sirve.
    pub fn enabled(&self) -> Vec<StreamProxy> {
        self.list()
            .into_iter()
            .filter(|item| item.enabled)
            .collect()
    }

    pub fn get(&self, id: &str) -> Option<StreamProxy> {
        self.streams
            .lock()
            .unwrap()
            .iter()
            .find(|item| item.id == id)
            .cloned()
    }

    /// Crea o actualiza. `reserved` son los puertos que nginx ya usa (panel, API, hosts, HTTPS).
    pub fn upsert(&self, mut item: StreamProxy, reserved: &[u16]) -> Result<StreamProxy, String> {
        item.name = item.name.trim().to_string();
        if item.name.is_empty() {
            return Err("el proxy necesita un nombre".into());
        }
        if item.name.chars().count() > MAX_NAME {
            return Err(format!("el nombre no puede pasar de {MAX_NAME} caracteres"));
        }
        item.targets = clean_targets(&item.targets)?;
        if item.targets.is_empty() {
            return Err("hace falta al menos un destino".into());
        }
        if item.targets.len() > MAX_TARGETS {
            return Err(format!("como mucho {MAX_TARGETS} destinos"));
        }
        validate_port(item.listen_port, reserved)?;

        let mut streams = self.streams.lock().unwrap();
        let clash = streams.iter().any(|other| {
            other.id != item.id
                && other.listen_port == item.listen_port
                && other.protocol == item.protocol
        });
        if clash {
            return Err(format!(
                "el puerto {} ya lo usa otro proxy {}",
                item.listen_port,
                item.protocol.label()
            ));
        }
        if item.id.trim().is_empty() {
            if streams.len() >= MAX_STREAMS {
                return Err(format!("máximo de {MAX_STREAMS} proxies"));
            }
            item.id = unique_id(&streams, &item.name);
            item.created_at_ms = now_ms();
            streams.push(item.clone());
        } else {
            let Some(existing) = streams.iter_mut().find(|other| other.id == item.id) else {
                return Err("proxy no encontrado".into());
            };
            item.created_at_ms = existing.created_at_ms;
            *existing = item.clone();
        }
        Self::save(&self.path, &streams)?;
        Ok(item)
    }

    pub fn delete(&self, id: &str) -> Result<bool, String> {
        let mut streams = self.streams.lock().unwrap();
        let before = streams.len();
        streams.retain(|item| item.id != id);
        if streams.len() == before {
            return Ok(false);
        }
        Self::save(&self.path, &streams)?;
        Ok(true)
    }

    fn save(path: &Path, streams: &[StreamProxy]) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(&StreamFile {
            streams: streams.to_vec(),
        })
        .map_err(|err| err.to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{raw}\n")).map_err(|err| err.to_string())?;
        std::fs::rename(&tmp, path).map_err(|err| err.to_string())
    }
}

/// Puerto válido: ni privilegiado ni ya ocupado por el panel o los vhosts.
fn validate_port(port: u16, reserved: &[u16]) -> Result<(), String> {
    if port < 1024 {
        return Err("los puertos por debajo de 1024 son privilegiados: usa otro".into());
    }
    if reserved.contains(&port) {
        return Err(format!(
            "el puerto {port} ya lo usa el panel o los hosts HTTP/HTTPS"
        ));
    }
    Ok(())
}

/// `host:puerto`, IPv6 entre corchetes y sin espacios.
fn clean_targets(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let text = entry.trim();
        if text.is_empty() {
            continue;
        }
        if !valid_target(text) {
            return Err(format!("«{text}» no es host:puerto"));
        }
        if !out.contains(&text.to_string()) {
            out.push(text.to_string());
        }
    }
    Ok(out)
}

fn valid_target(text: &str) -> bool {
    if text.starts_with("unix:") {
        return text.len() > 5;
    }
    if text
        .chars()
        .any(|c| c.is_whitespace() || "{};\\\"'".contains(c))
    {
        return false;
    }
    // IPv6: [::1]:5432
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let Some((addr, tail)) = rest.split_once(']') else {
            return false;
        };
        if addr.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        match tail.strip_prefix(':') {
            Some(port) => (addr, port),
            None => return false,
        }
    } else {
        match text.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => return false,
        }
    };
    !host.is_empty()
        && !port.is_empty()
        && port.parse::<u16>().map(|value| value > 0).unwrap_or(false)
}

/// Id estable a partir del nombre.
fn unique_id(streams: &[StreamProxy], name: &str) -> String {
    let base: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let base = base.trim_matches('-').to_string();
    let base = if base.is_empty() {
        "stream".to_string()
    } else {
        base
    };
    let taken = |candidate: &str| streams.iter().any(|item| item.id == candidate);
    if !taken(&base) {
        return base;
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !taken(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxy(port: u16, targets: &[&str]) -> StreamProxy {
        StreamProxy {
            id: String::new(),
            name: format!("p{port}"),
            listen_port: port,
            protocol: StreamProtocol::Tcp,
            targets: targets.iter().map(|t| t.to_string()).collect(),
            balance: StreamBalance::RoundRobin,
            proxy_protocol: false,
            enabled: true,
            created_at_ms: 0,
        }
    }

    #[test]
    fn guarda_y_recarga_los_proxies() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        let saved = store
            .upsert(proxy(5432, &["10.0.0.5:5432"]), &[8090, 3080, 8091, 8443])
            .expect("guardado");
        assert_eq!(saved.id, "p5432");
        assert_eq!(store.enabled().len(), 1);

        let reloaded = StreamStore::load(&dir.path().join("streams.json"));
        assert_eq!(reloaded.list().len(), 1);
        assert_eq!(reloaded.list()[0].targets, vec!["10.0.0.5:5432"]);
    }

    #[test]
    fn el_puerto_no_puede_ser_privilegiado_ni_chocar_con_el_panel() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        assert!(store.upsert(proxy(80, &["10.0.0.5:80"]), &[]).is_err());
        assert!(
            store
                .upsert(proxy(8090, &["10.0.0.5:80"]), &[8090])
                .is_err()
        );
        // El mismo puerto en TCP y UDP conviven: son espacios distintos.
        store.upsert(proxy(5353, &["10.0.0.5:53"]), &[]).unwrap();
        let mut udp = proxy(5353, &["10.0.0.5:53"]);
        udp.protocol = StreamProtocol::Udp;
        store.upsert(udp, &[]).unwrap();
        assert_eq!(store.list().len(), 2);
    }

    #[test]
    fn los_destinos_se_validan() {
        assert!(valid_target("10.0.0.5:5432"));
        assert!(valid_target("[::1]:5432"));
        assert!(valid_target("db.local:5432"));
        assert!(valid_target("unix:/run/x.sock"));
        assert!(!valid_target("10.0.0.5"));
        assert!(!valid_target("10.0.0.5:"));
        assert!(!valid_target("10.0.0.5:0"));
        assert!(!valid_target("10.0.0.5:5432; return 200"));
        assert!(!valid_target("[zzzz]:1"));
    }

    #[test]
    fn borrar_quita_el_proxy() {
        let dir = tempfile::tempdir().unwrap();
        let store = StreamStore::load(&dir.path().join("streams.json"));
        let saved = store.upsert(proxy(2222, &["10.0.0.5:22"]), &[]).unwrap();
        assert!(store.delete(&saved.id).unwrap());
        assert!(!store.delete(&saved.id).unwrap());
        assert!(store.list().is_empty());
    }
}
