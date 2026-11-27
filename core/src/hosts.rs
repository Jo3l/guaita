// SPDX-License-Identifier: GPL-3.0-only
//! Hosts gestionados por el panel. En esta fase se persisten en `hosts.json`; en F2.1 pasan a
//! SQLite con el resto del modelo, pero la API y el generador no cambian.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Un destino del host. Con un solo destino todo sigue como antes; con varios, el reparto lo hace
/// nginx (inspección apagada) o el core (inspección encendida).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UpstreamTarget {
    /// `http://host:puerto`, `https://host:puerto` o `unix:/ruta.sock`.
    pub url: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Solo se usa si los principales están caídos o apartados.
    #[serde(default)]
    pub backup: bool,
}

/// Cómo se reparte el tráfico entre varios destinos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Reparto suave por pesos (el de nginx por defecto).
    #[default]
    RoundRobin,
    /// Al destino con menos peticiones en vuelo.
    LeastConn,
    /// Misma IP de cliente, mismo destino.
    IpHash,
}

/// Tope de destinos por host: más que esto es señal de que el enrutado está mal montado.
pub const MAX_UPSTREAMS: usize = 16;

fn default_weight() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Host {
    /// Identificador que nginx manda en `X-Host-Id` y clave en la API. Si viene vacio se
    /// deriva del hostname.
    #[serde(default)]
    pub id: String,
    pub hostname: String,
    #[serde(default)]
    pub aliases: Vec<String>,
    /// `http://host:puerto` o `unix:/ruta.sock`. Atajo para un único destino.
    pub upstream: String,
    /// Destinos adicionales. Si está vacío manda `upstream`; si no, esta lista es la verdad.
    #[serde(default)]
    pub upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default = "default_true")]
    pub inspect: bool,
    /// Habla gRPC (HTTP/2 con conocimiento previo) hacia el upstream.
    #[serde(default)]
    pub grpc: bool,
    /// Escucha también en HTTPS (`GUAITA_HTTPS_PORT`) con el certificado del almacén.
    #[serde(default)]
    pub tls: bool,
    /// Pide el certificado por ACME (Let's Encrypt u otro) y lo renueva solo.
    #[serde(default)]
    pub acme: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Directivas extra dentro del `server{}` del host. Se valida antes de guardar.
    #[serde(default)]
    pub snippet: String,
}

fn default_true() -> bool {
    true
}

impl Host {
    /// Destinos efectivos: la lista si existe, si no el `upstream` suelto.
    pub fn targets(&self) -> Vec<UpstreamTarget> {
        if self.upstreams.is_empty() {
            vec![UpstreamTarget {
                url: self.upstream.clone(),
                weight: 1,
                backup: false,
            }]
        } else {
            self.upstreams.clone()
        }
    }

    /// Más de un destino: hay algo que repartir.
    pub fn balanced(&self) -> bool {
        self.targets().len() > 1
    }

    /// Nombre del bloque `upstream` en nginx.
    pub fn pool_name(&self) -> String {
        format!("guaita_{}", self.id)
    }
}

/// Campos opcionales para `PATCH /api/hosts/{id}`: lo que no llega no se toca.
#[derive(Debug, Default, Deserialize)]
pub struct HostPatch {
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub upstream: Option<String>,
    #[serde(default)]
    pub upstreams: Option<Vec<UpstreamTarget>>,
    #[serde(default)]
    pub balance: Option<Balance>,
    #[serde(default)]
    pub aliases: Option<Vec<String>>,
    #[serde(default)]
    pub inspect: Option<bool>,
    #[serde(default)]
    pub grpc: Option<bool>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub acme: Option<bool>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub snippet: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct HostFile {
    hosts: Vec<Host>,
}

pub struct HostStore {
    path: PathBuf,
    hosts: Mutex<Vec<Host>>,
}

impl HostStore {
    pub fn load(path: &Path) -> Self {
        let hosts = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HostFile>(&raw).ok())
            .map(|file| file.hosts)
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            hosts: Mutex::new(hosts),
        }
    }

    pub fn list(&self) -> Vec<Host> {
        let mut hosts = self.hosts.lock().unwrap().clone();
        hosts.sort_by(|a, b| a.hostname.cmp(&b.hostname));
        hosts
    }

    pub fn get(&self, id: &str) -> Option<Host> {
        self.hosts
            .lock()
            .unwrap()
            .iter()
            .find(|h| h.id == id)
            .cloned()
    }

    /// Crea si el id no existe, actualiza si existe. Devuelve el host guardado.
    pub fn upsert(&self, mut host: Host) -> Result<Host, String> {
        if host.id.trim().is_empty() {
            host.id = self.free_id(&host.hostname);
        }
        {
            let mut hosts = self.hosts.lock().unwrap();
            if let Some(existing) = hosts.iter_mut().find(|h| h.id == host.id) {
                *existing = host.clone();
            } else {
                if hosts.iter().any(|h| h.hostname == host.hostname) {
                    return Err(format!("ya existe un host con {}", host.hostname));
                }
                hosts.push(host.clone());
            }
            Self::save(&self.path, &hosts)?;
        }
        Ok(host)
    }

    pub fn delete(&self, id: &str) -> bool {
        let mut hosts = self.hosts.lock().unwrap();
        let before = hosts.len();
        hosts.retain(|h| h.id != id);
        if hosts.len() == before {
            return false;
        }
        Self::save(&self.path, &hosts).is_ok()
    }

    fn free_id(&self, hostname: &str) -> String {
        let base: String = hostname
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect();
        let base = base.trim_matches('-').to_string();
        let base = if base.is_empty() {
            "host".to_string()
        } else {
            base
        };
        let hosts = self.hosts.lock().unwrap();
        if !hosts.iter().any(|h| h.id == base) {
            return base;
        }
        for n in 2.. {
            let candidate = format!("{base}-{n}");
            if !hosts.iter().any(|h| h.id == candidate) {
                return candidate;
            }
        }
        unreachable!()
    }

    fn save(path: &Path, hosts: &[Host]) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(&HostFile {
            hosts: hosts.to_vec(),
        })
        .map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{raw}\n")).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, path).map_err(|e| e.to_string())
    }
}

/// Validacion de entrada de la API. Devuelve el mensaje de error para el panel.
pub fn validate(host: &Host) -> Result<(), String> {
    let hostname = host.hostname.trim();
    if hostname.is_empty() {
        return Err("el hostname es obligatorio".into());
    }
    if !hostname
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == '*')
    {
        return Err("el hostname solo admite letras, numeros, punto, guion y asterisco".into());
    }
    if !host.id.is_empty()
        && (host.id.len() > 64
            || !host
                .id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return Err("el id solo admite letras, numeros, guion y guion bajo".into());
    }
    let targets = host.targets();
    if targets.len() > MAX_UPSTREAMS {
        return Err(format!("como mucho {MAX_UPSTREAMS} destinos por host"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for target in &targets {
        validate_target(host, target)?;
        if seen.contains(&target.url.trim()) {
            return Err(format!("el destino {} está repetido", target.url.trim()));
        }
        seen.push(target.url.trim());
    }
    Ok(())
}

/// Un destino suelto: esquema conocido, peso razonable y las reglas de https/gRPC.
fn validate_target(host: &Host, target: &UpstreamTarget) -> Result<(), String> {
    let upstream = target.url.trim();
    if !(upstream.starts_with("http://")
        || upstream.starts_with("https://")
        || upstream.starts_with("unix:"))
    {
        return Err("el upstream debe empezar por http://, https:// o unix:".into());
    }
    if !(1..=100).contains(&target.weight) {
        return Err("el peso de un destino va de 1 a 100".into());
    }
    if upstream.starts_with("unix:") && host.balanced() {
        return Err("un unix: no se puede combinar con otros destinos".into());
    }
    if upstream.starts_with("https://") {
        // El core aún no tiene cliente TLS. Con `inspect` apagado es nginx quien habla con el
        // upstream, así que ahí sí vale; pasarlo por el core daría un 502 en cada petición.
        if host.grpc {
            return Err("gRPC por https:// todavía no está soportado; usa http:// o unix:".into());
        }
        if host.inspect {
            return Err(
                "un upstream https:// exige inspección desactivada: el core no tiene cliente TLS"
                    .into(),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(upstream: &str, inspect: bool, grpc: bool) -> Host {
        Host {
            id: "a".into(),
            hostname: "a.local".into(),
            aliases: vec![],
            upstream: upstream.into(),
            upstreams: vec![],
            balance: Balance::RoundRobin,
            inspect,
            grpc,
            tls: false,
            acme: false,
            enabled: true,
            snippet: String::new(),
        }
    }

    #[test]
    fn https_solo_sin_inspeccion() {
        assert!(validate(&host("https://app:8443", false, false)).is_ok());
        let err = validate(&host("https://app:8443", true, false)).unwrap_err();
        assert!(err.contains("cliente TLS"), "{err}");
    }

    #[test]
    fn grpc_no_admite_https() {
        let err = validate(&host("https://app:8443", false, true)).unwrap_err();
        assert!(err.contains("gRPC"), "{err}");
        assert!(validate(&host("http://app:50051", true, true)).is_ok());
        assert!(validate(&host("unix:/run/app.sock", true, true)).is_ok());
    }
}
