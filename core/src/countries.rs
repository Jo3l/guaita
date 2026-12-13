//! Country ranges for the edge.
//!
//! nginx carries no geo database and Guaita does not add binaries to the image, so the table is
//! data: one `<cidr>,<CC>` line per range in `<data>/geo/countries.txt`, which the core trims down
//! to the countries some host actually asks for and writes as `<data>/nginx/countries.map`. The
//! render includes that map in `geo $guaita_country`, and the lookup happens in nginx with no
//! interpreter in the path.
//!
//! The file is not shipped with the product: the ranges come from the regional internet registries
//! and the operator decides which copy to trust (the panel can fetch one URL). Without a file the
//! feature is simply inactive and the panel says so.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde::{Deserialize, Serialize};

type HttpsClient = Client<
    hyper_rustls::HttpsConnector<hyper_util::client::legacy::connect::HttpConnector>,
    Full<hyper::body::Bytes>,
>;

/// Cap on the downloaded table: the biggest public lists are a few tens of megabytes and a file
/// that keeps growing is a mistake, not a source.
const MAX_TABLE_BYTES: usize = 64 * 1024 * 1024;

/// One range of the table: a network and the country it is delegated to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    pub network: IpAddr,
    pub prefix: u8,
    pub code: String,
}

/// What the panel shows about the loaded table.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CountryStatus {
    /// Ranges read from the file (all countries, before filtering).
    pub ranges: usize,
    /// Distinct country codes present in the file.
    pub codes: usize,
    /// When the file was last written, in epoch milliseconds (0 = never).
    pub updated_ms: u64,
    /// Where the file came from (a URL, or `file` when it was dropped in by hand).
    pub source: String,
    /// Absolute path of the file the core reads.
    pub file: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Meta {
    #[serde(default)]
    source: String,
    #[serde(default)]
    updated_ms: u64,
}

/// The table, the file it came from and the map nginx reads.
pub struct CountryStore {
    data_file: PathBuf,
    meta_file: PathBuf,
    map_path: PathBuf,
    ranges: Mutex<Vec<Range>>,
    meta: Mutex<Meta>,
    client: HttpsClient,
}

impl CountryStore {
    /// Loads `<dir>/countries.txt` and `<dir>/countries.json` (the metadata), if they exist.
    pub fn new(dir: &Path, map_path: &Path) -> Self {
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_native_roots()
            .expect("system TLS roots")
            .https_or_http()
            .enable_http1()
            .build();
        let store = Self {
            data_file: dir.join("countries.txt"),
            meta_file: dir.join("countries.json"),
            map_path: map_path.to_path_buf(),
            ranges: Mutex::new(Vec::new()),
            meta: Mutex::new(Meta::default()),
            client: Client::builder(TokioExecutor::new())
                .pool_idle_timeout(Duration::from_secs(30))
                .build(connector),
        };
        store.reload();
        store
    }

    /// Downloads the table, keeps it and reports what came in. The operator picks the source: the
    /// product does not bundle one.
    pub async fn update(&self, url: &str) -> Result<CountryStatus, String> {
        let url = url.trim();
        if url.is_empty() {
            return Err("a URL is needed".to_string());
        }
        let uri: hyper::Uri = url
            .parse()
            .map_err(|_| format!("{url} is not a valid URL"))?;
        if !matches!(uri.scheme_str(), Some("http") | Some("https")) {
            return Err("only http and https are accepted".to_string());
        }
        let response = self
            .client
            .request(
                Request::builder()
                    .uri(uri)
                    .body(Full::new(hyper::body::Bytes::new()))
                    .map_err(|e| e.to_string())?,
            )
            .await
            .map_err(|e| format!("could not reach {url}: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("{url} answered {}", response.status()));
        }
        let body = response
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("the answer could not be read: {e}"))?
            .to_bytes();
        if body.len() > MAX_TABLE_BYTES {
            return Err("the file is too large to be a country table".to_string());
        }
        let text = String::from_utf8_lossy(&body);
        self.load_text(&text, url)
    }

    /// Re-reads the file from disk, keeping the previous table when it cannot be parsed.
    pub fn reload(&self) {
        if let Ok(raw) = std::fs::read_to_string(&self.data_file) {
            let ranges = parse(&raw);
            if !ranges.is_empty() {
                *self.ranges.lock().unwrap() = ranges;
            }
        }
        if let Ok(raw) = std::fs::read_to_string(&self.meta_file)
            && let Ok(meta) = serde_json::from_str::<Meta>(&raw)
        {
            *self.meta.lock().unwrap() = meta;
        }
    }

    pub fn status(&self) -> CountryStatus {
        let ranges = self.ranges.lock().unwrap();
        let meta = self.meta.lock().unwrap();
        let codes: BTreeSet<&str> = ranges.iter().map(|range| range.code.as_str()).collect();
        CountryStatus {
            ranges: ranges.len(),
            codes: codes.len(),
            updated_ms: meta.updated_ms,
            source: meta.source.clone(),
            file: self.data_file.display().to_string(),
        }
    }

    /// Replaces the table with `text` (the downloaded or manually dropped list) and persists it.
    pub fn load_text(&self, text: &str, source: &str) -> Result<CountryStatus, String> {
        let ranges = parse(text);
        if ranges.is_empty() {
            return Err("no range in the file: expected one `<cidr>,<CC>` per line".to_string());
        }
        if let Some(parent) = self.data_file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(&self.data_file, text).map_err(|e| e.to_string())?;
        let meta = Meta {
            source: source.to_string(),
            updated_ms: crate::feed::now_ms(),
        };
        if let Ok(raw) = serde_json::to_string_pretty(&meta) {
            let _ = std::fs::write(&self.meta_file, raw);
        }
        *self.ranges.lock().unwrap() = ranges;
        *self.meta.lock().unwrap() = meta;
        Ok(self.status())
    }

    /// Writes the map for the countries in `wanted`, sorted so an unchanged set produces an
    /// identical file (and no reload).
    pub fn write_map(&self, wanted: &BTreeSet<String>) -> std::io::Result<usize> {
        let ranges = self.ranges.lock().unwrap();
        let mut lines = String::from(
            "# country ranges the hosts ask for — generated by the core, do not edit\n",
        );
        let mut written = 0usize;
        for range in ranges.iter() {
            if !wanted.contains(&range.code) {
                continue;
            }
            let family = match range.network {
                IpAddr::V4(_) => 4,
                IpAddr::V6(_) => 6,
            };
            let max = if family == 4 { 32 } else { 128 };
            if range.prefix > max {
                continue;
            }
            lines.push_str(&format!(
                "{}/{} {};\n",
                range.network, range.prefix, range.code
            ));
            written += 1;
        }
        if let Some(parent) = self.map_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&self.map_path, lines)?;
        Ok(written)
    }

    /// How many ranges the table holds for one country: the panel uses it to warn about a code
    /// that the file does not cover.
    pub fn ranges_for(&self, code: &str) -> usize {
        self.ranges
            .lock()
            .unwrap()
            .iter()
            .filter(|range| range.code == code)
            .count()
    }
}

/// Reads `<cidr>,<CC>` (or `<cidr> <CC>`) lines. `#` starts a comment, blank lines are ignored and
/// anything that does not parse is skipped: a malformed line must not take the whole table down.
pub fn parse(text: &str) -> Vec<Range> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some((cidr, code)) = split_line(line) else {
            continue;
        };
        let code = code.trim().to_uppercase();
        if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        let Some((network, prefix)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(network) = network.trim().parse::<IpAddr>() else {
            continue;
        };
        let Ok(prefix) = prefix.trim().parse::<u8>() else {
            continue;
        };
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            continue;
        }
        out.push(Range {
            network,
            prefix,
            code,
        });
    }
    out
}

fn split_line(line: &str) -> Option<(&str, &str)> {
    match line.split_once(',') {
        Some((cidr, code)) => Some((cidr.trim(), code.trim())),
        None => line.split_once(char::is_whitespace),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_accepts_csv_and_space_separated_lines() {
        let text = "\
# delegated ranges
1.2.3.0/24,ES
5.6.0.0/16 FR
  9.9.9.9/32,es
2a00:1450::/29,NL
not-a-range,ZZ
1.2.3.0/99,XX
";
        let ranges = parse(text);
        assert_eq!(ranges.len(), 4, "{ranges:?}");
        assert_eq!(ranges[0].code, "ES");
        assert_eq!(ranges[0].prefix, 24);
        assert_eq!(ranges[1].code, "FR");
        // Upper-cased so the render and the maps agree on one spelling.
        assert_eq!(ranges[2].code, "ES");
        assert_eq!(ranges[3].code, "NL");
    }

    #[test]
    fn the_map_only_carries_the_countries_in_use() {
        let dir = tempfile::tempdir().expect("tempdir");
        let map_path = dir.path().join("nginx/countries.map");
        let store = CountryStore::new(dir.path(), &map_path);
        store
            .load_text("1.2.3.0/24,ES\n5.6.0.0/16,FR\n9.9.9.0/24,ES\n", "test")
            .expect("load");
        let mut wanted = BTreeSet::new();
        wanted.insert("ES".to_string());
        let written = store.write_map(&wanted).expect("map");
        assert_eq!(written, 2);
        let map = std::fs::read_to_string(&map_path).expect("map file");
        assert!(map.contains("1.2.3.0/24 ES;"), "{map}");
        assert!(map.contains("9.9.9.0/24 ES;"), "{map}");
        assert!(!map.contains("FR"), "{map}");
        // A code the file does not carry is reported, not invented.
        assert_eq!(store.ranges_for("FR"), 1);
        assert_eq!(store.ranges_for("DE"), 0);
    }

    #[test]
    fn a_broken_file_does_not_wipe_the_loaded_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        let map_path = dir.path().join("nginx/countries.map");
        let store = CountryStore::new(dir.path(), &map_path);
        store.load_text("1.2.3.0/24,ES\n", "test").expect("load");
        assert!(store.load_text("nothing useful\n", "test").is_err());
        assert_eq!(store.status().ranges, 1);
    }
}
