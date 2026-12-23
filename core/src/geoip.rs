// SPDX-License-Identifier: GPL-3.0-only
//! Optional MaxMind GeoLite2 geolocation for nginx traffic.
//!
//! The databases are not baked into the image: the operator saves a free MaxMind license key in
//! Settings -> Geolocation and the core downloads `GeoLite2-City` and `GeoLite2-ASN` into
//! `/data/geoip` (`.tmp` + rename) and refreshes them when they get old. The key lives in
//! `/data/geoip.json` (0600) and is never returned by the API, only its last four characters.
//!
//! Without a database the server-side aggregates carry no country/ASN and the panel keeps
//! geolocating in the browser with ipwho.is; with one, the panel asks the core instead and no
//! visitor IP leaves the installation.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use maxminddb::{Mmap, Reader, geoip2};
use serde::{Deserialize, Serialize};

type HttpsClient = Client<hyper_rustls::HttpsConnector<HttpConnector>, Full<Bytes>>;
type Db = Reader<Mmap>;

pub const DEFAULT_DOWNLOAD_BASE: &str = "https://download.maxmind.com/app/geoip_download";
const CITY_EDITION: &str = "GeoLite2-City";
const ASN_EDITION: &str = "GeoLite2-ASN";
const CITY_FILE: &str = "GeoLite2-City.mmdb";
const ASN_FILE: &str = "GeoLite2-ASN.mmdb";
const MAX_DOWNLOAD: usize = 256 * 1024 * 1024;
const MAX_MMDB: usize = 200 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const REFRESH_AGE_SECS: u64 = 7 * 24 * 60 * 60;
const UPDATE_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(180);

/// Normalised geolocation for one address, as returned by the GeoLite2 databases.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GeoData {
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub continent: String,
    #[serde(default)]
    pub lat: Option<f64>,
    #[serde(default)]
    pub lon: Option<f64>,
    #[serde(default)]
    pub timezone: String,
    #[serde(default)]
    pub asn: Option<u32>,
    #[serde(default)]
    pub asn_org: String,
    #[serde(default)]
    pub asn_class: String,
    #[serde(default)]
    pub flag: String,
}

impl GeoData {
    /// True when there is something worth showing (ASN alone still counts).
    pub fn is_present(&self) -> bool {
        !self.country_code.is_empty() || self.asn.is_some()
    }
}

/// What the panel may see about the GeoLite2 setup.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GeoIpStatus {
    pub configured: bool,
    pub key_hint: String,
    /// City database loaded: server-side lookups replace ipwho.is in the panel.
    pub enabled: bool,
    pub city_present: bool,
    pub asn_present: bool,
    pub city_build_ms: Option<u64>,
    pub asn_build_ms: Option<u64>,
    pub city_bytes: u64,
    pub asn_bytes: u64,
    pub downloading: bool,
    pub last_error: Option<String>,
    pub last_check_ms: u64,
    /// Distinct ASNs in the embedded hosting classification list.
    pub hosting_asns: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct GeoPrefs {
    #[serde(default)]
    license_key: String,
}

#[derive(Default)]
struct Inner {
    city: Option<Db>,
    asn: Option<Db>,
    city_build_ms: Option<u64>,
    asn_build_ms: Option<u64>,
    city_bytes: u64,
    asn_bytes: u64,
}

pub struct GeoIpStore {
    dir: PathBuf,
    settings_path: PathBuf,
    base_url: String,
    prefs: RwLock<GeoPrefs>,
    inner: RwLock<Inner>,
    downloading: AtomicBool,
    last_error: Mutex<Option<String>>,
    last_check_ms: AtomicU64,
    client: HttpsClient,
}

impl GeoIpStore {
    pub fn load(dir: &Path, settings_path: &Path, base_url: Option<String>) -> Self {
        let prefs: GeoPrefs = fs::read(settings_path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        let mut inner = Inner::default();
        let mut errors = Vec::new();
        for (name, is_city) in [(CITY_FILE, true), (ASN_FILE, false)] {
            let path = dir.join(name);
            if path.exists() {
                match open_db(&path) {
                    Ok((reader, bytes, build_ms)) => {
                        if is_city {
                            inner.city = Some(reader);
                            inner.city_bytes = bytes;
                            inner.city_build_ms = Some(build_ms);
                        } else {
                            inner.asn = Some(reader);
                            inner.asn_bytes = bytes;
                            inner.asn_build_ms = Some(build_ms);
                        }
                    }
                    Err(err) => errors.push(format!("{name}: {err}")),
                }
            }
        }
        let last_error = if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        };
        Self {
            dir: dir.to_path_buf(),
            settings_path: settings_path.to_path_buf(),
            base_url: base_url
                .filter(|base| !base.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_DOWNLOAD_BASE.to_string()),
            prefs: RwLock::new(prefs),
            inner: RwLock::new(inner),
            downloading: AtomicBool::new(false),
            last_error: Mutex::new(last_error),
            last_check_ms: AtomicU64::new(0),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    /// City database loaded: the panel can rely on the server instead of ipwho.is.
    pub fn enabled(&self) -> bool {
        self.inner
            .read()
            .map(|inner| inner.city.is_some())
            .unwrap_or(false)
    }

    pub fn key(&self) -> String {
        self.prefs
            .read()
            .map(|prefs| prefs.license_key.clone())
            .unwrap_or_default()
    }

    pub fn view(&self) -> GeoIpStatus {
        let key = self.key();
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        GeoIpStatus {
            configured: !key.is_empty(),
            key_hint: if key.len() > 4 {
                key[key.len() - 4..].to_string()
            } else {
                String::new()
            },
            enabled: inner.city.is_some(),
            city_present: inner.city.is_some(),
            asn_present: inner.asn.is_some(),
            city_build_ms: inner.city_build_ms,
            asn_build_ms: inner.asn_build_ms,
            city_bytes: inner.city_bytes,
            asn_bytes: inner.asn_bytes,
            downloading: self.downloading.load(Ordering::Acquire),
            last_error,
            last_check_ms: self.last_check_ms.load(Ordering::Relaxed),
            hosting_asns: crate::asn::hosting_count(),
        }
    }

    /// Saves the license key (0600). An empty string forgets it; the downloaded databases stay
    /// until the operator removes them, so lookups keep working offline.
    pub fn save_key(&self, raw: &str) -> Result<GeoIpStatus, String> {
        let key = raw.trim();
        if !key.is_empty()
            && (key.len() > 128
                || !key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'))
        {
            return Err("the license key has unexpected characters".into());
        }
        let changed = self.key() != key;
        let prefs = GeoPrefs {
            license_key: key.to_string(),
        };
        if let Some(parent) = self.settings_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|err| format!("could not create the data dir: {err}"))?;
        }
        let raw_json = serde_json::to_vec(&prefs)
            .map_err(|err| format!("could not encode settings: {err}"))?;
        let tmp = self.settings_path.with_extension("json.tmp");
        let mut file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|err| format!("could not save the license key: {err}"))?;
        file.write_all(&raw_json)
            .map_err(|err| format!("could not save the license key: {err}"))?;
        let _ = file.sync_all();
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        fs::rename(&tmp, &self.settings_path)
            .map_err(|err| format!("could not save the license key: {err}"))?;
        let mut prefs = self.prefs.write().unwrap_or_else(|err| err.into_inner());
        prefs.license_key = key.to_string();
        drop(prefs);
        if changed {
            *self
                .last_error
                .lock()
                .unwrap_or_else(|err| err.into_inner()) = None;
        }
        Ok(self.view())
    }

    /// Starts a database update in the background. Returns false when one is already running.
    pub fn spawn_update(self: &Arc<Self>) -> bool {
        if self.downloading.swap(true, Ordering::AcqRel) {
            return false;
        }
        let store = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(err) = store.update_all().await {
                *store
                    .last_error
                    .lock()
                    .unwrap_or_else(|err| err.into_inner()) = Some(err);
            }
            store.downloading.store(false, Ordering::Release);
        });
        true
    }

    /// Weekly-ish refresh loop, started once at boot.
    pub fn spawn_updater(self: Arc<Self>) {
        tokio::spawn(async move {
            loop {
                if !self.key().is_empty() && self.needs_update() {
                    self.spawn_update();
                }
                tokio::time::sleep(UPDATE_INTERVAL).await;
            }
        });
    }

    fn needs_update(&self) -> bool {
        for name in [CITY_FILE, ASN_FILE] {
            let path = self.dir.join(name);
            match fs::metadata(&path) {
                Ok(meta) => {
                    let age = meta
                        .modified()
                        .ok()
                        .and_then(|modified| SystemTime::now().duration_since(modified).ok())
                        .map(|age| age.as_secs())
                        .unwrap_or(u64::MAX);
                    if age >= REFRESH_AGE_SECS {
                        return true;
                    }
                }
                Err(_) => return true,
            }
        }
        false
    }

    async fn update_all(&self) -> Result<(), String> {
        let key = self.key();
        if key.is_empty() {
            return Err("save a MaxMind license key first".into());
        }
        *self
            .last_error
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
        self.last_check_ms.store(now_ms(), Ordering::Relaxed);
        let mut errors = Vec::new();
        let mut city_new = None;
        let mut asn_new = None;
        let mut key_rejected = false;

        match self.fetch_and_install(CITY_EDITION, CITY_FILE, &key).await {
            Ok(installed) => city_new = Some(installed),
            Err(err) => {
                key_rejected = err.contains("license key");
                errors.push(format!("{CITY_EDITION}: {err}"));
            }
        }
        if !key_rejected {
            match self.fetch_and_install(ASN_EDITION, ASN_FILE, &key).await {
                Ok(installed) => asn_new = Some(installed),
                Err(err) => errors.push(format!("{ASN_EDITION}: {err}")),
            }
        }

        if city_new.is_some() || asn_new.is_some() {
            let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
            if let Some((reader, bytes, build_ms)) = city_new {
                inner.city = Some(reader);
                inner.city_bytes = bytes;
                inner.city_build_ms = Some(build_ms);
            }
            if let Some((reader, bytes, build_ms)) = asn_new {
                inner.asn = Some(reader);
                inner.asn_bytes = bytes;
                inner.asn_build_ms = Some(build_ms);
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("; "))
        }
    }

    async fn fetch_and_install(
        &self,
        edition: &str,
        file_name: &str,
        key: &str,
    ) -> Result<(Db, u64, u64), String> {
        let url = build_download_url(&self.base_url, edition, key)?;
        let archive = self.fetch(&url, key).await?;
        let dir = self.dir.clone();
        let tmp = dir.join(format!("{file_name}.tmp"));
        let dest = dir.join(file_name);
        let edition_owned = edition.to_string();
        tokio::task::spawn_blocking(move || -> Result<(Db, u64, u64), String> {
            fs::create_dir_all(&dir)
                .map_err(|err| format!("could not create the geoip dir: {err}"))?;
            let mmdb = extract_mmdb(&archive)?;
            let mmdb_len = mmdb.len() as u64;
            {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o644)
                    .open(&tmp)
                    .map_err(|err| {
                        format!("could not write the {edition_owned} database: {err}")
                    })?;
                file.write_all(&mmdb).map_err(|err| {
                    format!("could not write the {edition_owned} database: {err}")
                })?;
                let _ = file.sync_all();
            }
            let reader = match unsafe { Reader::open_mmap(&tmp) } {
                Ok(reader) => reader,
                Err(err) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!(
                        "the downloaded {edition_owned} database is not valid: {err}"
                    ));
                }
            };
            fs::rename(&tmp, &dest)
                .map_err(|err| format!("could not install the {edition_owned} database: {err}"))?;
            let build_ms = reader.metadata().build_epoch.saturating_mul(1000);
            Ok((reader, mmdb_len, build_ms))
        })
        .await
        .map_err(|err| format!("the database extraction failed: {err}"))?
    }

    async fn fetch(&self, url: &str, key: &str) -> Result<Vec<u8>, String> {
        let mut current: Uri = url
            .parse()
            .map_err(|_| "the MaxMind download address is invalid".to_string())?;
        for _ in 0..=MAX_REDIRECTS {
            let request = Request::builder()
                .method(Method::GET)
                .uri(&current)
                .header("user-agent", "guaita-geoip")
                .body(Full::new(Bytes::new()))
                .map_err(|_| "could not build the MaxMind request".to_string())?;
            let response = tokio::time::timeout(FETCH_TIMEOUT, self.client.request(request))
                .await
                .map_err(|_| "MaxMind took too long to answer".to_string())?
                .map_err(|err| {
                    let detail = err.to_string().replace(key, "***");
                    format!("could not reach MaxMind: {detail}")
                })?;
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|location| resolve_location(&current, location))
                    .ok_or_else(|| "MaxMind answered with an invalid redirect".to_string())?;
                current = location;
                continue;
            }
            if !status.is_success() {
                let code = status.as_u16();
                return Err(match code {
                    401 | 403 => format!("MaxMind rejected the license key (HTTP {code})"),
                    404 => {
                        "MaxMind could not find that database for this account (HTTP 404)".into()
                    }
                    _ => format!("MaxMind answered HTTP {code}"),
                });
            }
            if let Some(length) = response
                .headers()
                .get("content-length")
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<u64>().ok())
                && length > MAX_DOWNLOAD as u64
            {
                return Err("the database download is too large".into());
            }
            let mut body = response.into_body();
            let mut out = Vec::new();
            loop {
                let frame = tokio::time::timeout(FETCH_TIMEOUT, body.frame())
                    .await
                    .map_err(|_| "MaxMind stopped sending the database".to_string())?;
                let Some(frame) = frame else { break };
                let frame = frame.map_err(|err| {
                    let detail = err.to_string().replace(key, "***");
                    format!("the database download was interrupted: {detail}")
                })?;
                if let Ok(data) = frame.into_data() {
                    if out.len() + data.len() > MAX_DOWNLOAD {
                        return Err("the database download is too large".into());
                    }
                    out.extend_from_slice(&data);
                }
            }
            if out.is_empty() {
                return Err("MaxMind sent an empty download".into());
            }
            return Ok(out);
        }
        Err("too many redirects from MaxMind".into())
    }

    /// Resolves an address against the loaded databases. Private and loopback addresses return
    /// None: they are LAN traffic, not visitors.
    pub fn lookup(&self, raw_ip: &str) -> Option<GeoData> {
        let ip = crate::muted::normalize_ip(raw_ip)?;
        if crate::rules::is_allowlisted(&ip.to_string()) {
            return None;
        }
        let inner = self.inner.read().ok()?;
        if inner.city.is_none() && inner.asn.is_none() {
            return None;
        }
        let mut geo = GeoData::default();
        let mut found = false;
        if let Some(reader) = inner.city.as_ref()
            && let Ok(record) = reader.lookup(ip)
            && let Ok(Some(city)) = record.decode::<geoip2::City>()
        {
            found = true;
            let (code, name) = if let Some(code) = city.country.iso_code {
                (code, city.country.names.english.unwrap_or(code))
            } else if let Some(code) = city.registered_country.iso_code {
                (code, city.registered_country.names.english.unwrap_or(code))
            } else {
                ("", "")
            };
            let code = code.to_ascii_uppercase();
            geo.country_code = clip(&code, 2);
            geo.country = clip(name, 80);
            geo.flag = country_flag(&geo.country_code);
            geo.continent = clip(
                city.continent
                    .names
                    .english
                    .or(city.continent.code)
                    .unwrap_or(""),
                80,
            );
            if let Some(first) = city.subdivisions.first() {
                geo.region = clip(first.names.english.unwrap_or(""), 80);
            }
            geo.city = clip(city.city.names.english.unwrap_or(""), 80);
            geo.lat = city.location.latitude;
            geo.lon = city.location.longitude;
            geo.timezone = clip(city.location.time_zone.unwrap_or(""), 64);
        }
        if let Some(reader) = inner.asn.as_ref()
            && let Ok(record) = reader.lookup(ip)
            && let Ok(Some(asn)) = record.decode::<geoip2::Asn>()
        {
            found = true;
            geo.asn = asn.autonomous_system_number;
            geo.asn_org = clip(asn.autonomous_system_organization.unwrap_or(""), 120);
            geo.asn_class = crate::asn::classify_label(geo.asn);
        }
        if found && geo.is_present() {
            Some(geo)
        } else {
            None
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn clip(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

/// Two-letter country code -> regional indicator flag; empty when the code is not A-Z.
pub fn country_flag(code: &str) -> String {
    let mut flag = String::new();
    for letter in code.chars().filter(|ch| ch.is_ascii_alphabetic()).take(2) {
        let base = 0x1F1E6u32 + (letter.to_ascii_uppercase() as u32 - 'A' as u32);
        if let Some(symbol) = char::from_u32(base) {
            flag.push(symbol);
        }
    }
    flag
}

fn build_download_url(base: &str, edition: &str, key: &str) -> Result<String, String> {
    if key.is_empty()
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err("the MaxMind license key is invalid".into());
    }
    let separator = if base.contains('?') { '&' } else { '?' };
    Ok(format!(
        "{base}{separator}edition_id={edition}&license_key={key}&suffix=tar.gz"
    ))
}

fn resolve_location(base: &Uri, location: &str) -> Option<Uri> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.parse::<Uri>().ok();
    }
    if let Some(rest) = location.strip_prefix('/') {
        let scheme = base.scheme_str()?;
        let authority = base.authority()?;
        return format!("{scheme}://{authority}/{rest}").parse::<Uri>().ok();
    }
    None
}

fn open_db(path: &Path) -> Result<(Db, u64, u64), String> {
    let bytes = fs::metadata(path).map(|meta| meta.len()).unwrap_or(0);
    // SAFETY: the databases are replaced with `.tmp` + rename, never modified or truncated in
    // place, so the mapped inode stays untouched for as long as the reader exists.
    let reader = unsafe { Reader::open_mmap(path) }
        .map_err(|err| format!("could not open the database: {err}"))?;
    let build_ms = reader.metadata().build_epoch.saturating_mul(1000);
    Ok((reader, bytes, build_ms))
}

fn extract_mmdb(archive: &[u8]) -> Result<Vec<u8>, String> {
    let mut gz = GzDecoder::new(archive);
    let mut header = [0u8; 512];
    loop {
        match gz.read_exact(&mut header) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Err("the archive did not contain an .mmdb file".into());
            }
            Err(err) => return Err(format!("could not read the archive: {err}")),
        }
        if header.iter().all(|byte| *byte == 0) {
            return Err("the archive did not contain an .mmdb file".into());
        }
        let name = tar_text(&header[0..100]);
        let size_field = tar_text(&header[124..136]);
        let size_text = size_field.trim();
        if size_text.is_empty() || !size_text.bytes().all(|byte| (b'0'..=b'7').contains(&byte)) {
            return Err("the archive has an invalid entry size".into());
        }
        let size = usize::from_str_radix(size_text, 8)
            .map_err(|_| "the archive has an invalid entry size".to_string())?;
        if size > MAX_MMDB {
            return Err("the database in the archive is too large".into());
        }
        let padded = size.div_ceil(512) * 512;
        if name.ends_with(".mmdb") {
            let mut data = vec![0u8; size];
            gz.read_exact(&mut data)
                .map_err(|err| format!("could not read the database entry: {err}"))?;
            let skip = padded - size;
            if skip > 0 {
                let mut padding = vec![0u8; skip];
                gz.read_exact(&mut padding)
                    .map_err(|err| format!("could not read the archive padding: {err}"))?;
            }
            return Ok(data);
        }
        let mut left = padded;
        let mut buffer = [0u8; 64 * 1024];
        while left > 0 {
            let chunk = left.min(buffer.len());
            gz.read_exact(&mut buffer[..chunk])
                .map_err(|err| format!("could not skip an archive entry: {err}"))?;
            left -= chunk;
        }
    }
}

fn tar_text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .trim_matches('\0')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn temp_store(city: Option<&[u8]>, asn: Option<&[u8]>) -> (tempfile::TempDir, Arc<GeoIpStore>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).expect("geo dir");
        if let Some(bytes) = city {
            fs::write(geo_dir.join(CITY_FILE), bytes).expect("city fixture");
        }
        if let Some(bytes) = asn {
            fs::write(geo_dir.join(ASN_FILE), bytes).expect("asn fixture");
        }
        let settings = dir.path().join("geoip.json");
        let store = GeoIpStore::load(&geo_dir, &settings, Some("http://127.0.0.1:1/test".into()));
        (dir, Arc::new(store))
    }

    fn tar_with(name: &str, data: &[u8]) -> Vec<u8> {
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        let size = format!("{:07o}\0", data.len());
        header[124..124 + size.len()].copy_from_slice(size.as_bytes());
        header[156] = b'0';
        header[148..156].copy_from_slice(b"        ");
        let checksum: u32 = header.iter().map(|byte| *byte as u32).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        header[148..148 + checksum_field.len()].copy_from_slice(checksum_field.as_bytes());
        let mut tar = Vec::new();
        tar.extend_from_slice(&header);
        tar.extend_from_slice(data);
        let padding = (512 - data.len() % 512) % 512;
        tar.extend(std::iter::repeat_n(0u8, padding));
        tar.extend_from_slice(&[0u8; 1024]);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    #[test]
    fn extracts_the_mmdb_entry_from_a_tar_gz() {
        let fixture = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let archive = tar_with("GeoLite2-City_20260101/GeoLite2-City.mmdb", fixture);
        let extracted = extract_mmdb(&archive).expect("extract");
        assert_eq!(extracted, fixture);
        let directory_only = tar_with("GeoLite2-City_20260101/README.txt", b"hello");
        assert!(extract_mmdb(&directory_only).is_err());
    }

    #[test]
    fn the_license_key_is_stored_0600_and_only_its_hint_is_visible() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = dir.path().join("geoip.json");
        let store = GeoIpStore::load(&dir.path().join("geoip"), &settings, None);
        let view = store.save_key("abcd1234efgh").expect("save");
        assert!(view.configured);
        assert_eq!(view.key_hint, "efgh");
        let mode = fs::metadata(&settings)
            .expect("settings")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert!(store.save_key("bad key!").is_err());
        let forgotten = store.save_key("").expect("forget");
        assert!(!forgotten.configured);
    }

    #[test]
    fn looks_up_city_and_asn_from_the_loaded_databases() {
        let city = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let (_guard, store) = temp_store(Some(city), Some(asn));
        assert!(store.enabled());
        let geo = store.lookup("216.160.83.56").expect("city lookup");
        assert_eq!(geo.country_code, "US");
        assert_eq!(geo.flag, "\u{1f1fa}\u{1f1f8}");
        assert!(!geo.city.is_empty());
        assert!(geo.lat.is_some() && geo.lon.is_some());
        assert!(store.lookup("127.0.0.1").is_none());
        assert!(store.lookup("10.1.2.3").is_none());

        let (_guard_asn, asn_store) = temp_store(None, Some(asn));
        assert!(!asn_store.enabled());
        let geo = asn_store.lookup("1.128.0.1").expect("asn lookup");
        assert_eq!(geo.asn, Some(1221));
        assert_eq!(geo.asn_class, "other");
        assert!(geo.asn_org.contains("Telstra"));
    }

    #[tokio::test]
    async fn downloads_follows_a_redirect_and_installs_both_databases() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let city_fixture = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn_fixture = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let city_archive = tar_with("GeoLite2-City_20260101/GeoLite2-City.mmdb", city_fixture);
        let asn_archive = tar_with("GeoLite2-ASN_20260101/GeoLite2-ASN.mmdb", asn_fixture);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buffer = [0u8; 2048];
                let read = socket.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let first = request.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("");
                let is_city = path.contains("City") || request.contains("GeoLite2-City");
                let response = if path.starts_with("/download") {
                    let target = if is_city {
                        "GeoLite2-City"
                    } else {
                        "GeoLite2-ASN"
                    };
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/file/{target}.tar.gz\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    )
                    .into_bytes()
                } else {
                    let body: &[u8] = if is_city { &city_archive } else { &asn_archive };
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(body);
                    out
                };
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        let settings = dir.path().join("geoip.json");
        let store = GeoIpStore::load(&geo_dir, &settings, Some(format!("http://{addr}/download")));
        store.save_key("abcd1234").expect("save");
        store.update_all().await.expect("update");
        let view = store.view();
        assert!(view.city_present && view.asn_present, "{view:?}");
        assert!(view.city_bytes > 0 && view.asn_bytes > 0);
        assert_eq!(
            store.lookup("216.160.83.56").expect("lookup").country_code,
            "US"
        );
        assert_eq!(store.lookup("1.128.0.1").expect("lookup").asn, Some(1221));
        server.abort();
    }

    #[test]
    fn builds_the_download_url_without_leaking_it_in_errors() {
        let url = build_download_url(DEFAULT_DOWNLOAD_BASE, CITY_EDITION, "key123").expect("url");
        assert!(url.starts_with(DEFAULT_DOWNLOAD_BASE));
        assert!(url.contains("edition_id=GeoLite2-City"));
        assert!(url.contains("license_key=key123"));
        assert!(build_download_url(DEFAULT_DOWNLOAD_BASE, CITY_EDITION, "bad key").is_err());
    }
}
