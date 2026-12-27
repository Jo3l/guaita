// SPDX-License-Identifier: GPL-3.0-only
//! DB-IP Lite geolocation (country and ASN) for nginx traffic.
//!
//! The databases are not baked into the image: the core downloads the free DB-IP Lite country and
//! ASN databases into `/data/geoip` (`.tmp` + rename) and refreshes them weekly. No account or
//! licence key is needed. IP geolocation data by DB-IP (https://db-ip.com), used under CC BY 4.0.
//!
//! The country database resolves the country and continent of an address; coordinates come from
//! the embedded country centres (Natural Earth, public domain) so the map can place visitors at
//! country level. The ASN database resolves the network and its hosting classification.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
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

pub const DEFAULT_BASE_URL: &str = "https://download.db-ip.com/free";
const COUNTRY_KIND: &str = "country";
const ASN_KIND: &str = "asn";
const COUNTRY_FILE: &str = "dbip-country-lite.mmdb";
const ASN_FILE: &str = "dbip-asn-lite.mmdb";
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;
const MAX_MMDB: usize = 128 * 1024 * 1024;
const MAX_REDIRECTS: usize = 5;
const REFRESH_AGE_SECS: u64 = 7 * 24 * 60 * 60;
const UPDATE_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const FETCH_TIMEOUT: Duration = Duration::from_secs(180);

/// Normalised geolocation for one address, resolved from the loaded databases.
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

/// What the panel may see about the location data.
#[derive(Debug, Clone, Default, Serialize)]
pub struct GeoIpStatus {
    /// Country database loaded: lookups resolve the country of every visitor.
    pub enabled: bool,
    pub country_present: bool,
    pub asn_present: bool,
    pub country_build_ms: Option<u64>,
    pub asn_build_ms: Option<u64>,
    pub country_bytes: u64,
    pub asn_bytes: u64,
    pub downloading: bool,
    pub last_error: Option<String>,
    pub last_check_ms: u64,
    /// Distinct ASNs in the embedded hosting classification list.
    pub hosting_asns: usize,
}

#[derive(Default)]
struct Inner {
    country: Option<Db>,
    asn: Option<Db>,
    country_build_ms: Option<u64>,
    asn_build_ms: Option<u64>,
    country_bytes: u64,
    asn_bytes: u64,
}

pub struct GeoIpStore {
    dir: PathBuf,
    base_url: String,
    inner: RwLock<Inner>,
    downloading: AtomicBool,
    last_error: Mutex<Option<String>>,
    last_check_ms: AtomicU64,
    client: HttpsClient,
}

impl GeoIpStore {
    pub fn load(dir: &Path, base_url: Option<String>) -> Self {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        let mut inner = Inner::default();
        let mut errors = Vec::new();
        for (name, is_country) in [(COUNTRY_FILE, true), (ASN_FILE, false)] {
            let path = dir.join(name);
            if path.exists() {
                match open_db(&path) {
                    Ok((reader, bytes, build_ms)) => {
                        if is_country {
                            inner.country = Some(reader);
                            inner.country_bytes = bytes;
                            inner.country_build_ms = Some(build_ms);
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
            base_url: base_url
                .filter(|base| !base.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_BASE_URL.to_string()),
            inner: RwLock::new(inner),
            downloading: AtomicBool::new(false),
            last_error: Mutex::new(last_error),
            last_check_ms: AtomicU64::new(0),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        }
    }

    /// Country database loaded: lookups resolve the country of every visitor.
    pub fn enabled(&self) -> bool {
        self.inner
            .read()
            .map(|inner| inner.country.is_some())
            .unwrap_or(false)
    }

    pub fn view(&self) -> GeoIpStatus {
        let inner = self.inner.read().unwrap_or_else(|err| err.into_inner());
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        GeoIpStatus {
            enabled: inner.country.is_some(),
            country_present: inner.country.is_some(),
            asn_present: inner.asn.is_some(),
            country_build_ms: inner.country_build_ms,
            asn_build_ms: inner.asn_build_ms,
            country_bytes: inner.country_bytes,
            asn_bytes: inner.asn_bytes,
            downloading: self.downloading.load(Ordering::Acquire),
            last_error,
            last_check_ms: self.last_check_ms.load(Ordering::Relaxed),
            hosting_asns: crate::asn::hosting_count(),
        }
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

    /// Weekly refresh loop, started once at boot. The first pass is immediate.
    pub fn spawn_updater(self: Arc<Self>) {
        tokio::spawn(async move {
            loop {
                if self.needs_update() {
                    self.spawn_update();
                }
                tokio::time::sleep(UPDATE_INTERVAL).await;
            }
        });
    }

    fn needs_update(&self) -> bool {
        for name in [COUNTRY_FILE, ASN_FILE] {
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
        *self
            .last_error
            .lock()
            .unwrap_or_else(|err| err.into_inner()) = None;
        self.last_check_ms.store(now_ms(), Ordering::Relaxed);
        let mut errors = Vec::new();
        let mut country_new = None;
        let mut asn_new = None;

        match self.fetch_and_install(COUNTRY_KIND, COUNTRY_FILE).await {
            Ok(installed) => country_new = Some(installed),
            Err(err) => errors.push(format!("country: {err}")),
        }
        match self.fetch_and_install(ASN_KIND, ASN_FILE).await {
            Ok(installed) => asn_new = Some(installed),
            Err(err) => errors.push(format!("asn: {err}")),
        }

        if country_new.is_some() || asn_new.is_some() {
            let mut inner = self.inner.write().unwrap_or_else(|err| err.into_inner());
            if let Some((reader, bytes, build_ms)) = country_new {
                inner.country = Some(reader);
                inner.country_bytes = bytes;
                inner.country_build_ms = Some(build_ms);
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
        kind: &str,
        file_name: &str,
    ) -> Result<(Db, u64, u64), String> {
        let now = SystemTime::now();
        let mut last_error = None;
        for months_back in [0, 1] {
            let month = month_tag(now, months_back);
            let url = format!(
                "{}/dbip-{kind}-lite-{month}.mmdb.gz",
                self.base_url.trim_end_matches('/')
            );
            match self.fetch(&url).await {
                Ok(gz) => return self.install(kind, file_name, &gz).await,
                Err(err) => last_error = Some(err),
            }
        }
        Err(last_error.unwrap_or_else(|| "no download was attempted".into()))
    }

    async fn install(
        &self,
        kind: &str,
        file_name: &str,
        gz: &[u8],
    ) -> Result<(Db, u64, u64), String> {
        let dir = self.dir.clone();
        let tmp = dir.join(format!("{file_name}.tmp"));
        let dest = dir.join(file_name);
        let kind_owned = kind.to_string();
        let gz = gz.to_vec();
        tokio::task::spawn_blocking(move || -> Result<(Db, u64, u64), String> {
            fs::create_dir_all(&dir)
                .map_err(|err| format!("could not create the geoip dir: {err}"))?;
            let mut out = Vec::new();
            let mut decoder = GzDecoder::new(&gz[..]);
            let mut buffer = [0u8; 64 * 1024];
            loop {
                let read = decoder.read(&mut buffer).map_err(|err| {
                    format!("the downloaded {kind_owned} data is not usable: {err}")
                })?;
                if read == 0 {
                    break;
                }
                if out.len() + read > MAX_MMDB {
                    return Err(format!("the downloaded {kind_owned} database is too large"));
                }
                out.extend_from_slice(&buffer[..read]);
            }
            if out.is_empty() {
                return Err(format!("the downloaded {kind_owned} database is empty"));
            }
            {
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o644)
                    .open(&tmp)
                    .map_err(|err| format!("could not write the {kind_owned} database: {err}"))?;
                file.write_all(&out)
                    .map_err(|err| format!("could not write the {kind_owned} database: {err}"))?;
                let _ = file.sync_all();
            }
            let reader = match unsafe { Reader::open_mmap(&tmp) } {
                Ok(reader) => reader,
                Err(err) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(format!(
                        "the downloaded {kind_owned} database is not valid: {err}"
                    ));
                }
            };
            if let Err(err) = check(&reader, &kind_owned) {
                let _ = fs::remove_file(&tmp);
                return Err(err);
            }
            let mmdb_len = out.len() as u64;
            fs::rename(&tmp, &dest)
                .map_err(|err| format!("could not install the {kind_owned} database: {err}"))?;
            let build_ms = reader.metadata().build_epoch.saturating_mul(1000);
            Ok((reader, mmdb_len, build_ms))
        })
        .await
        .map_err(|err| format!("the database extraction failed: {err}"))?
    }

    async fn fetch(&self, url: &str) -> Result<Vec<u8>, String> {
        let mut current: Uri = url
            .parse()
            .map_err(|_| "the location data download address is invalid".to_string())?;
        for _ in 0..=MAX_REDIRECTS {
            let request = Request::builder()
                .method(Method::GET)
                .uri(&current)
                .header("user-agent", "guaita-geoip")
                .body(Full::new(Bytes::new()))
                .map_err(|_| "could not build the request for the location data".to_string())?;
            let response = tokio::time::timeout(FETCH_TIMEOUT, self.client.request(request))
                .await
                .map_err(|_| "the location data server took too long to answer".to_string())?
                .map_err(|err| format!("could not reach the location data server: {err}"))?;
            let status = response.status();
            if status.is_redirection() {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .and_then(|location| resolve_location(&current, location))
                    .ok_or_else(|| {
                        "the location data server answered with an invalid redirect".to_string()
                    })?;
                current = location;
                continue;
            }
            if !status.is_success() {
                let code = status.as_u16();
                return Err(match code {
                    404 => "the database file is not published yet (HTTP 404)".into(),
                    _ => format!("the location data server answered HTTP {code}"),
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
                    .map_err(|_| {
                        "the location data server stopped sending the download".to_string()
                    })?;
                let Some(frame) = frame else { break };
                let frame =
                    frame.map_err(|err| format!("the database download was interrupted: {err}"))?;
                if let Ok(data) = frame.into_data() {
                    if out.len() + data.len() > MAX_DOWNLOAD {
                        return Err("the database download is too large".into());
                    }
                    out.extend_from_slice(&data);
                }
            }
            if out.is_empty() {
                return Err("the location data server sent an empty download".into());
            }
            return Ok(out);
        }
        Err("too many redirects from the location data server".into())
    }

    /// Resolves an address against the loaded databases. Private and loopback addresses return
    /// None: they are LAN traffic, not visitors.
    pub fn lookup(&self, raw_ip: &str) -> Option<GeoData> {
        let ip = crate::muted::normalize_ip(raw_ip)?;
        if crate::rules::is_local_network(ip) {
            return None;
        }
        let inner = self.inner.read().ok()?;
        if inner.country.is_none() && inner.asn.is_none() {
            return None;
        }
        let mut geo = GeoData::default();
        let mut found = false;
        if let Some(reader) = inner.country.as_ref()
            && let Ok(record) = reader.lookup(ip)
            && let Ok(Some(country)) = record.decode::<geoip2::Country>()
        {
            found = true;
            let code = country.country.iso_code.unwrap_or("").to_ascii_uppercase();
            let mut name = country.country.names.english.unwrap_or("");
            if name.is_empty() {
                name = &code;
            }
            geo.country_code = clip(&code, 2);
            geo.country = clip(name, 80);
            geo.flag = country_flag(&geo.country_code);
            geo.continent = clip(
                country
                    .continent
                    .names
                    .english
                    .or(country.continent.code)
                    .unwrap_or(""),
                80,
            );
            if let Some((lat, lon)) = country_center(&geo.country_code) {
                geo.lat = Some(lat);
                geo.lon = Some(lon);
            }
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

/// Country centre (latitude, longitude) from the embedded table, used to place country-level
/// visitors on the map.
fn country_center(code: &str) -> Option<(f64, f64)> {
    static CENTERS: OnceLock<HashMap<String, (f64, f64)>> = OnceLock::new();
    let table = CENTERS.get_or_init(|| {
        include_str!("../assets/geo/country_centers.csv")
            .lines()
            .filter_map(|line| {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    return None;
                }
                let mut parts = line.split(',');
                let code = parts.next()?.trim().to_ascii_uppercase();
                let lat: f64 = parts.next()?.trim().parse().ok()?;
                let lon: f64 = parts.next()?.trim().parse().ok()?;
                Some((code, (lat, lon)))
            })
            .collect()
    });
    table.get(code).copied()
}

/// `YYYY-MM` for the current month or `months_back` months before it (UTC).
fn month_tag(now: SystemTime, months_back: i32) -> String {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let ym = year * 12 + (m - 1) - i64::from(months_back);
    let yy = ym.div_euclid(12);
    let mm = ym.rem_euclid(12) + 1;
    format!("{yy:04}-{mm:02}")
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

/// Makes sure a just-downloaded file is a complete database of the expected kind.
fn check(reader: &Reader<Mmap>, kind: &str) -> Result<(), String> {
    let metadata = reader.metadata();
    if metadata.node_count < 100 {
        return Err(format!("the downloaded {kind} database is incomplete"));
    }
    let database_type = metadata.database_type.to_ascii_lowercase();
    let expected = if kind == COUNTRY_KIND {
        database_type.contains("country") || database_type.contains("city")
    } else {
        database_type.contains("asn")
    };
    if !expected {
        return Err(format!(
            "the downloaded file is not a {kind} database ({})",
            metadata.database_type
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn gz(data: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data).expect("gzip write");
        encoder.finish().expect("gzip finish")
    }

    fn temp_store(
        country: Option<&[u8]>,
        asn: Option<&[u8]>,
    ) -> (tempfile::TempDir, Arc<GeoIpStore>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).expect("geo dir");
        if let Some(bytes) = country {
            fs::write(geo_dir.join(COUNTRY_FILE), bytes).expect("country fixture");
        }
        if let Some(bytes) = asn {
            fs::write(geo_dir.join(ASN_FILE), bytes).expect("asn fixture");
        }
        let store = GeoIpStore::load(&geo_dir, Some("http://127.0.0.1:1/test".into()));
        (dir, Arc::new(store))
    }

    #[test]
    fn month_tags_go_back_from_the_current_month() {
        let now = UNIX_EPOCH + Duration::from_secs(1_797_350_400); // 2026-12-15 UTC
        assert_eq!(month_tag(now, 0), "2026-12");
        assert_eq!(month_tag(now, 1), "2026-11");
        let january = UNIX_EPOCH + Duration::from_secs(1_768_000_000); // 2026-01-09 UTC
        assert_eq!(month_tag(january, 0), "2026-01");
        assert_eq!(month_tag(january, 1), "2025-12");
    }

    #[test]
    fn looks_up_country_asn_and_country_centre_from_the_loaded_databases() {
        let country = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let (_guard, store) = temp_store(Some(country), Some(asn));
        assert!(store.enabled());
        let geo = store.lookup("216.160.83.56").expect("country lookup");
        assert_eq!(geo.country_code, "US");
        assert_eq!(geo.flag, "\u{1f1fa}\u{1f1f8}");
        assert!(!geo.country.is_empty());
        assert!(geo.lat.is_some() && geo.lon.is_some());
        assert_eq!(geo.continent, "North America");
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
    async fn downloads_both_databases_and_installs_them() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let country = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let country_archive = gz(country);
        let asn_archive = gz(asn);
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
                let response = if path.starts_with("/dbip-country-lite-") {
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        country_archive.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(&country_archive);
                    out
                } else if path.starts_with("/dbip-asn-lite-") {
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        asn_archive.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(&asn_archive);
                    out
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        let store = GeoIpStore::load(&geo_dir, Some(format!("http://{addr}")));
        store.update_all().await.expect("update");
        let view = store.view();
        assert!(
            view.enabled && view.country_present && view.asn_present,
            "{view:?}"
        );
        assert!(view.country_bytes > 0 && view.asn_bytes > 0);
        assert!(view.country_build_ms.is_some());
        assert_eq!(
            store.lookup("216.160.83.56").expect("lookup").country_code,
            "US"
        );
        assert_eq!(store.lookup("1.128.0.1").expect("lookup").asn, Some(1221));
        server.abort();
    }

    #[tokio::test]
    async fn falls_back_to_the_previous_month_when_the_current_one_is_missing() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let country = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        let asn = include_bytes!("../tests/fixtures/GeoLite2-ASN-Test.mmdb");
        let country_archive = gz(country);
        let asn_archive = gz(asn);
        let current = month_tag(SystemTime::now(), 0);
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
                let missing = path.contains(&current);
                let body: &[u8] = if path.starts_with("/dbip-country-lite-") {
                    &country_archive
                } else {
                    &asn_archive
                };
                let response = if missing {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                } else if path.starts_with("/dbip-country-lite-")
                    || path.starts_with("/dbip-asn-lite-")
                {
                    let mut out = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .into_bytes();
                    out.extend_from_slice(body);
                    out
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_vec()
                };
                let _ = socket.write_all(&response).await;
                let _ = socket.shutdown().await;
            }
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        let store = GeoIpStore::load(&geo_dir, Some(format!("http://{addr}")));
        store.update_all().await.expect("update");
        assert!(store.view().enabled && store.view().asn_present);
        server.abort();
    }

    #[tokio::test]
    async fn a_broken_download_never_replaces_the_previous_copy() {
        let dir = tempfile::tempdir().expect("tempdir");
        let geo_dir = dir.path().join("geoip");
        fs::create_dir_all(&geo_dir).expect("geo dir");
        let country = include_bytes!("../tests/fixtures/GeoIP2-City-Test.mmdb");
        fs::write(geo_dir.join(COUNTRY_FILE), country).expect("fixture");
        let store = GeoIpStore::load(&geo_dir, Some("http://127.0.0.1:1".into()));
        // Unusable payload: a gzip member containing text, not a database.
        let broken = gz(b"this is not a database");
        let err = store
            .install(COUNTRY_KIND, COUNTRY_FILE, &broken)
            .await
            .expect_err("must reject");
        assert!(err.contains("not valid") || err.contains("not usable"));
        assert_eq!(
            store.lookup("216.160.83.56").expect("lookup").country_code,
            "US"
        );
    }
}
