// SPDX-License-Identifier: GPL-3.0-only
//! Hosts gestionados por el panel. En esta fase se persisten en `hosts.json`; en F2.1 pasan a
//! SQLite con el resto del modelo, pero la API y el generador no cambian.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Id fijo del host comodín. Es el `default_server` de nginx y no se puede borrar.
pub const DEFAULT_HOST_ID: &str = "default";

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

/// Qué hace nginx con las peticiones del host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// Reenvía al upstream (o al core si la inspección está encendida).
    #[default]
    Proxy,
    /// Responde 404 sin tocar ningún upstream.
    NotFound,
    /// Cierra la conexión sin respuesta (444 de nginx).
    NoResponse,
    /// Redirige a otra URL con un 3xx.
    Redirect,
    /// Devuelve HTML propio con un 200.
    Html,
}

/// Tope de destinos por host: más que esto es señal de que el enrutado está mal montado.
pub const MAX_UPSTREAMS: usize = 16;

/// Tope del HTML de respuesta: un `server{}` gigante acaba pesando en cada recarga.
pub const MAX_HTML_BYTES: usize = 256 * 1024;

fn default_weight() -> u32 {
    1
}

fn default_true() -> bool {
    true
}

fn default_redirect_code() -> u16 {
    302
}

/// Ruta con su propio destino, servida antes del `location /` del host (estilo NPM
/// «custom location»): `/api` a otro puerto, `/static` a un CDN, un `unix:` a un servicio local.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Location {
    /// Prefijo de ruta (`/api`) o coincidencia exacta (`= /salud`). Siempre empieza por `/` o `= /`.
    pub path: String,
    /// `http://host:puerto`, `https://host:puerto` o `unix:/ruta.sock`.
    pub upstream: String,
}

/// Tope de ubicaciones por host.
pub const MAX_LOCATIONS: usize = 20;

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
    #[serde(default)]
    pub upstream: String,
    /// Destinos adicionales. Si está vacío manda `upstream`; si no, esta lista es la verdad.
    #[serde(default)]
    pub upstreams: Vec<UpstreamTarget>,
    #[serde(default)]
    pub balance: Balance,
    #[serde(default)]
    pub response: ResponseMode,
    #[serde(default)]
    pub redirect_to: String,
    #[serde(default = "default_redirect_code")]
    pub redirect_code: u16,
    #[serde(default)]
    pub html: String,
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
    /// Solo HTTPS: el puerto de hosts responde `301` al de HTTPS.
    #[serde(default)]
    pub force_https: bool,
    /// Añade `Strict-Transport-Security` en el vhost TLS.
    #[serde(default)]
    pub hsts: bool,
    /// OCSP stapling en el vhost TLS (necesita un resolver en el bloque `http`).
    #[serde(default)]
    pub ocsp: bool,
    /// Ubicaciones propias, antes del `location /`.
    #[serde(default)]
    pub locations: Vec<Location>,
    /// Listas de acceso vinculadas (basic auth y reglas de IP).
    #[serde(default)]
    pub access_lists: Vec<String>,
    /// Usuarios de acceso sueltos, además de los de las listas.
    #[serde(default)]
    pub access_users: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Directivas extra dentro del `server{}` del host. Se valida antes de guardar.
    #[serde(default)]
    pub snippet: String,
    /// Host comodín de nginx. Solo puede haber uno y se corresponde con `DEFAULT_HOST_ID`.
    #[serde(default, rename = "default")]
    pub is_default: bool,
}

impl Default for Host {
    fn default() -> Host {
        Host {
            id: String::new(),
            hostname: String::new(),
            aliases: Vec::new(),
            upstream: String::new(),
            upstreams: Vec::new(),
            balance: Balance::RoundRobin,
            response: ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: default_redirect_code(),
            html: String::new(),
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            force_https: false,
            hsts: false,
            ocsp: false,
            locations: Vec::new(),
            access_lists: Vec::new(),
            access_users: Vec::new(),
            enabled: true,
            snippet: String::new(),
            is_default: false,
        }
    }
}

impl Host {
    /// El host que nginx usa cuando ningún `server_name` coincide.
    pub fn default_host() -> Host {
        Host {
            id: DEFAULT_HOST_ID.to_string(),
            hostname: "_".to_string(),
            response: ResponseMode::NotFound,
            inspect: false,
            is_default: true,
            ..Host::default()
        }
    }

    /// Destinos efectivos: la lista si existe, si no el `upstream` suelto.
    pub fn targets(&self) -> Vec<UpstreamTarget> {
        if self.upstreams.is_empty() {
            if self.upstream.trim().is_empty() {
                return Vec::new();
            }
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
        self.response == ResponseMode::Proxy && self.targets().len() > 1
    }

    /// Nombre del bloque `upstream` en nginx.
    pub fn pool_name(&self) -> String {
        format!("guaita_{}", self.id)
    }

    /// ¿Es el host comodín? La verdad está en la bandera y en el id fijo.
    pub fn is_default_host(&self) -> bool {
        self.is_default || self.id == DEFAULT_HOST_ID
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
    pub response: Option<ResponseMode>,
    #[serde(default)]
    pub redirect_to: Option<String>,
    #[serde(default)]
    pub redirect_code: Option<u16>,
    #[serde(default)]
    pub html: Option<String>,
    #[serde(default)]
    pub inspect: Option<bool>,
    #[serde(default)]
    pub grpc: Option<bool>,
    #[serde(default)]
    pub tls: Option<bool>,
    #[serde(default)]
    pub acme: Option<bool>,
    #[serde(default)]
    pub force_https: Option<bool>,
    #[serde(default)]
    pub hsts: Option<bool>,
    #[serde(default)]
    pub ocsp: Option<bool>,
    #[serde(default)]
    pub locations: Option<Vec<Location>>,
    #[serde(default)]
    pub access_lists: Option<Vec<String>>,
    #[serde(default)]
    pub access_users: Option<Vec<String>>,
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
        let mut hosts = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<HostFile>(&raw).ok())
            .map(|file| file.hosts)
            .unwrap_or_default();
        let changed = Self::normalize(&mut hosts);
        if changed {
            // El host default recién creado debe quedar en disco desde el primer arranque.
            let _ = Self::save(path, &hosts);
        }
        Self {
            path: path.to_path_buf(),
            hosts: Mutex::new(hosts),
        }
    }

    /// Garantiza exactamente un host default, siempre activo y con el id fijo.
    fn normalize(hosts: &mut Vec<Host>) -> bool {
        let mut changed = false;
        let canonical = hosts
            .iter()
            .position(|h| h.id == DEFAULT_HOST_ID)
            .or_else(|| hosts.iter().position(|h| h.is_default));
        for (index, host) in hosts.iter_mut().enumerate() {
            let should = Some(index) == canonical;
            if host.is_default != should {
                host.is_default = should;
                changed = true;
            }
        }
        match canonical {
            Some(index) => {
                let host = &mut hosts[index];
                if host.id != DEFAULT_HOST_ID {
                    host.id = DEFAULT_HOST_ID.to_string();
                    changed = true;
                }
                if host.hostname != "_" {
                    host.hostname = "_".to_string();
                    changed = true;
                }
                if !host.enabled {
                    host.enabled = true;
                    changed = true;
                }
                if host.inspect {
                    host.inspect = false;
                    changed = true;
                }
                if host.grpc {
                    host.grpc = false;
                    changed = true;
                }
                if !host.aliases.is_empty() {
                    host.aliases.clear();
                    changed = true;
                }
                if host.tls || host.acme || host.force_https || host.hsts || host.ocsp {
                    host.tls = false;
                    host.acme = false;
                    host.force_https = false;
                    host.hsts = false;
                    host.ocsp = false;
                    changed = true;
                }
                if !host.locations.is_empty()
                    || !host.access_lists.is_empty()
                    || !host.access_users.is_empty()
                {
                    host.locations.clear();
                    host.access_lists.clear();
                    host.access_users.clear();
                    changed = true;
                }
            }
            None => {
                hosts.push(Host::default_host());
                changed = true;
            }
        }
        changed
    }

    pub fn list(&self) -> Vec<Host> {
        let mut hosts = self.hosts.lock().unwrap().clone();
        hosts.sort_by(|a, b| {
            b.is_default_host()
                .cmp(&a.is_default_host())
                .then(a.hostname.cmp(&b.hostname))
        });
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
        if host.id == DEFAULT_HOST_ID {
            host.is_default = true;
            host.hostname = "_".to_string();
            host.enabled = true;
            host.inspect = false;
            host.grpc = false;
            host.aliases.clear();
            host.tls = false;
            host.acme = false;
            host.force_https = false;
            host.hsts = false;
            host.ocsp = false;
            host.locations.clear();
            host.access_lists.clear();
            host.access_users.clear();
        } else {
            host.is_default = false;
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

    /// Borra un host. El default nunca se borra.
    pub fn delete(&self, id: &str) -> Result<bool, String> {
        if id == DEFAULT_HOST_ID {
            return Err("el host default no se puede borrar".into());
        }
        let mut hosts = self.hosts.lock().unwrap();
        if hosts.iter().any(|h| h.id == id && h.is_default_host()) {
            return Err("el host default no se puede borrar".into());
        }
        let before = hosts.len();
        hosts.retain(|h| h.id != id);
        if hosts.len() == before {
            return Ok(false);
        }
        Self::save(&self.path, &hosts)?;
        Ok(true)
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

    match host.response {
        ResponseMode::Proxy => {
            let targets = host.targets();
            if targets.is_empty() {
                return Err("un host con forward necesita al menos un destino".into());
            }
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
        }
        ResponseMode::Redirect => {
            let url = host.redirect_to.trim();
            if !(url.starts_with("http://") || url.starts_with("https://")) {
                return Err("la redireccion debe empezar por http:// o https://".into());
            }
            if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(
                    "la URL de redireccion no puede llevar espacios ni saltos de linea".into(),
                );
            }
            if !matches!(host.redirect_code, 301 | 302 | 303 | 307 | 308) {
                return Err("el codigo de redireccion debe ser 301, 302, 303, 307 u 308".into());
            }
        }
        ResponseMode::Html => {
            if host.html.trim().is_empty() {
                return Err("el HTML de respuesta no puede estar vacio".into());
            }
            if host.html.len() > MAX_HTML_BYTES {
                return Err(format!(
                    "el HTML de respuesta no puede superar {} KiB",
                    MAX_HTML_BYTES / 1024
                ));
            }
        }
        ResponseMode::NotFound | ResponseMode::NoResponse => {}
    }

    if host.force_https && !host.tls {
        return Err("para forzar HTTPS el host tiene que escuchar también en TLS".into());
    }
    if (host.hsts || host.ocsp) && !host.tls {
        return Err("HSTS y OCSP solo tienen sentido con TLS activado".into());
    }
    validate_locations(host)?;
    for id in &host.access_lists {
        if !crate::access::safe_id(id) {
            return Err(format!("id de lista de acceso inválido: {id}"));
        }
    }
    for id in &host.access_users {
        if !crate::access::safe_id(id) {
            return Err(format!("id de usuario de acceso inválido: {id}"));
        }
    }
    Ok(())
}

/// Ubicaciones propias: rutas nginx seguras y con destino conocido, sin repetir prefijo.
fn validate_locations(host: &Host) -> Result<(), String> {
    if host.locations.len() > MAX_LOCATIONS {
        return Err(format!("como mucho {MAX_LOCATIONS} ubicaciones por host"));
    }
    let mut seen: Vec<&str> = Vec::new();
    for location in &host.locations {
        let path = location.path.trim();
        let exact = path.starts_with("= /");
        if !(path.starts_with('/') || exact) {
            return Err("la ruta de una ubicación empieza por «/» o «= /»".into());
        }
        if path == "/" {
            return Err("«/» ya es la ubicación principal del host".into());
        }
        if path
            .chars()
            .any(|c| c.is_whitespace() || "{};\"'".contains(c))
        {
            return Err(format!("la ruta «{path}» lleva caracteres no permitidos"));
        }
        let upstream = location.upstream.trim();
        if !(upstream.starts_with("http://")
            || upstream.starts_with("https://")
            || upstream.starts_with("unix:"))
        {
            return Err(
                "el destino de una ubicación debe empezar por http://, https:// o unix:".into(),
            );
        }
        if upstream
            .chars()
            .any(|c| c.is_whitespace() || "{};\"'".contains(c))
        {
            return Err("el destino de una ubicación lleva caracteres no permitidos".into());
        }
        if seen.contains(&path) {
            return Err(format!("la ruta «{path}» está repetida"));
        }
        seen.push(path);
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
        // El core habla TLS con las raíces del sistema y verifica el nombre del destino.
        // gRPC sigue siendo h2c: con TLS no está soportado.
        if host.grpc {
            return Err("gRPC por https:// todavía no está soportado; usa http:// o unix:".into());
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
            response: ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            inspect,
            grpc,
            tls: false,
            acme: false,
            enabled: true,
            snippet: String::new(),
            is_default: false,
            ..Host::default()
        }
    }

    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "guaita-hosts-{tag}-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default()
        ))
    }

    #[test]
    fn https_vale_con_y_sin_inspeccion() {
        // El core tiene cliente TLS con las raíces del sistema.
        assert!(validate(&host("https://app:8443", false, false)).is_ok());
        assert!(validate(&host("https://app:8443", true, false)).is_ok());
    }

    #[test]
    fn grpc_no_admite_https() {
        let err = validate(&host("https://app:8443", false, true)).unwrap_err();
        assert!(err.contains("gRPC"), "{err}");
        assert!(validate(&host("http://app:50051", true, true)).is_ok());
        assert!(validate(&host("unix:/run/app.sock", true, true)).is_ok());
    }

    #[test]
    fn los_modos_sin_proxy_no_exigen_upstream() {
        let mut sin = host("", false, false);
        sin.response = ResponseMode::NotFound;
        assert!(validate(&sin).is_ok());

        sin.response = ResponseMode::NoResponse;
        assert!(validate(&sin).is_ok());

        sin.response = ResponseMode::Redirect;
        sin.redirect_to = "https://example.com/nuevo".into();
        assert!(validate(&sin).is_ok());
        sin.redirect_code = 307;
        assert!(validate(&sin).is_ok());
        sin.redirect_code = 200;
        assert!(validate(&sin).is_err());

        sin.redirect_code = 301;
        sin.redirect_to = "ftp://example.com".into();
        assert!(validate(&sin).is_err());

        sin.response = ResponseMode::Html;
        sin.html = String::new();
        assert!(validate(&sin).is_err());
        sin.html = "<h1>hola</h1>".into();
        assert!(validate(&sin).is_ok());
    }

    #[test]
    fn proxy_sin_destino_es_invalido() {
        let mut vacio = host("", false, false);
        vacio.upstreams.clear();
        let err = validate(&vacio).unwrap_err();
        assert!(err.contains("forward"), "{err}");
    }

    #[test]
    fn el_host_default_siempre_existe_y_no_se_borra() {
        let path = temp_path("default");
        let _ = std::fs::remove_file(&path);
        let store = HostStore::load(&path);
        let hosts = store.list();
        assert_eq!(hosts.len(), 1, "{hosts:?}");
        assert!(hosts[0].is_default);
        assert_eq!(hosts[0].id, DEFAULT_HOST_ID);
        assert_eq!(hosts[0].hostname, "_");
        assert_eq!(hosts[0].response, ResponseMode::NotFound);
        assert!(store.delete(DEFAULT_HOST_ID).is_err());

        // Un host normal convive con el default y este sigue siendo el primero.
        let mut normal = host("http://127.0.0.1:3000", true, false);
        normal.id = "app".into();
        normal.hostname = "app.local".into();
        store.upsert(normal).unwrap();
        let hosts = store.list();
        assert_eq!(hosts.len(), 2);
        assert!(hosts[0].is_default);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn el_default_no_se_puede_desactivar_ni_renombrar() {
        let path = temp_path("default-force");
        let _ = std::fs::remove_file(&path);
        let store = HostStore::load(&path);
        let mut edited = store.get(DEFAULT_HOST_ID).unwrap();
        edited.hostname = "otro.local".into();
        edited.enabled = false;
        edited.inspect = true;
        let saved = store.upsert(edited).unwrap();
        assert_eq!(saved.hostname, "_");
        assert!(saved.enabled);
        assert!(!saved.inspect);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn las_ubicaciones_mal_formadas_se_rechazan() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.locations = vec![Location {
            path: "api".into(),
            upstream: "http://10.0.0.5:8080".into(),
        }];
        assert!(validate(&web).is_err(), "sin barra inicial");

        web.locations = vec![Location {
            path: "/api".into(),
            upstream: "10.0.0.5:8080".into(),
        }];
        assert!(validate(&web).is_err(), "sin esquema");

        web.locations = vec![
            Location {
                path: "/api".into(),
                upstream: "http://10.0.0.5:8080".into(),
            },
            Location {
                path: "/api".into(),
                upstream: "http://10.0.0.6:8080".into(),
            },
        ];
        assert!(validate(&web).is_err(), "ruta repetida");

        web.locations = vec![Location {
            path: "/".into(),
            upstream: "http://10.0.0.5:8080".into(),
        }];
        assert!(validate(&web).is_err(), "la raíz ya existe");

        web.locations = vec![Location {
            path: "/api".into(),
            upstream: "http://10.0.0.5:8080".into(),
        }];
        assert!(validate(&web).is_ok(), "{:?}", validate(&web));
    }

    #[test]
    fn forzar_https_y_hsts_exigen_tls() {
        let mut web = host("http://127.0.0.1:3000", true, false);
        web.force_https = true;
        assert!(validate(&web).is_err(), "sin TLS no hay a dónde saltar");
        web.tls = true;
        assert!(validate(&web).is_ok());

        let mut web = host("http://127.0.0.1:3000", true, false);
        web.hsts = true;
        assert!(validate(&web).is_err());
        web.tls = true;
        assert!(validate(&web).is_ok());
    }
}
