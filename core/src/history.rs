// SPDX-License-Identifier: GPL-3.0-only
//! Historial de versiones de cada host.
//!
//! Un fichero JSON por versión en `/data/history/<host_id>/<versión>.json`, con el host
//! completo tal como quedó guardado. Se conservan las últimas `KEEP` versiones. Es el paso
//! previo a SQLite: la API es la misma (`list`, `get`, `record`).

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::hosts::Host;

/// Versiones conservadas por host.
const KEEP: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub version: u64,
    pub created_ms: u64,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default = "default_action")]
    pub action: String,
    pub host: Host,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryMeta {
    pub version: u64,
    pub created_ms: u64,
    pub author: Option<String>,
    pub action: String,
    pub hostname: String,
}

fn default_action() -> String {
    "save".to_string()
}

pub struct History {
    dir: PathBuf,
}

impl History {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// Guarda una versión del host. Los ids raros (con `/` o `..`) se rechazan.
    pub fn record(&self, host: &Host, author: Option<&str>, action: &str) -> Option<Entry> {
        let dir = self.host_dir(&host.id)?;
        std::fs::create_dir_all(&dir).ok()?;
        let version = self.next_version(&dir);
        let entry = Entry {
            version,
            created_ms: now_ms(),
            author: author.map(str::to_string),
            action: action.to_string(),
            host: host.clone(),
        };
        let raw = serde_json::to_vec_pretty(&entry).ok()?;
        let tmp = dir.join(format!("{version}.tmp"));
        std::fs::write(&tmp, raw).ok()?;
        std::fs::rename(&tmp, dir.join(format!("{version}.json"))).ok()?;
        self.prune(&dir);
        Some(entry)
    }

    /// Metadatos de las versiones, de la más nueva a la más vieja.
    pub fn list(&self, host_id: &str) -> Vec<EntryMeta> {
        let Some(dir) = self.host_dir(host_id) else {
            return Vec::new();
        };
        let mut entries: Vec<EntryMeta> = self
            .versions(&dir)
            .into_iter()
            .filter_map(|version| self.get(host_id, version))
            .map(|entry| EntryMeta {
                version: entry.version,
                created_ms: entry.created_ms,
                author: entry.author,
                action: entry.action,
                hostname: entry.host.hostname,
            })
            .collect();
        entries.sort_by(|a, b| b.version.cmp(&a.version));
        entries
    }

    /// Borra todas las versiones de un host (al eliminarlo).
    pub fn purge(&self, host_id: &str) {
        let Some(dir) = self.host_dir(host_id) else {
            return;
        };
        std::fs::remove_dir_all(dir).ok();
    }

    pub fn get(&self, host_id: &str, version: u64) -> Option<Entry> {
        let dir = self.host_dir(host_id)?;
        let raw = std::fs::read_to_string(dir.join(format!("{version}.json"))).ok()?;
        serde_json::from_str(&raw).ok()
    }

    fn host_dir(&self, host_id: &str) -> Option<PathBuf> {
        if !safe_id(host_id) {
            return None;
        }
        Some(self.dir.join(host_id))
    }

    fn versions(&self, dir: &Path) -> Vec<u64> {
        let Ok(read) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        let mut versions: Vec<u64> = read
            .filter_map(|item| item.ok())
            .filter_map(|item| {
                let path = item.path();
                if path.extension().and_then(|ext| ext.to_str()) != Some("json") {
                    return None;
                }
                path.file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(|stem| stem.parse().ok())
            })
            .collect();
        versions.sort_unstable();
        versions
    }

    fn next_version(&self, dir: &Path) -> u64 {
        self.versions(dir).last().map(|last| last + 1).unwrap_or(1)
    }

    fn prune(&self, dir: &Path) {
        let versions = self.versions(dir);
        if versions.len() <= KEEP {
            return;
        }
        for version in &versions[..versions.len() - KEEP] {
            std::fs::remove_file(dir.join(format!("{version}.json"))).ok();
        }
    }
}

fn safe_id(host_id: &str) -> bool {
    !host_id.is_empty()
        && host_id.len() <= 64
        && host_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str, snippet: &str) -> Host {
        Host {
            id: id.to_string(),
            hostname: format!("{id}.local"),
            aliases: vec![],
            upstream: "http://127.0.0.1:3000".to_string(),
            upstreams: vec![],
            balance: crate::hosts::Balance::RoundRobin,
            inspect: true,
            grpc: false,
            tls: false,
            acme: false,
            enabled: true,
            snippet: snippet.to_string(),
            response: crate::hosts::ResponseMode::Proxy,
            redirect_to: String::new(),
            redirect_code: 302,
            html: String::new(),
            is_default: false,
            ..Host::default()
        }
    }

    #[test]
    fn guarda_versiones_correlativas() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        assert_eq!(
            history
                .record(&host("a", ""), None, "create")
                .unwrap()
                .version,
            1
        );
        assert_eq!(
            history
                .record(
                    &host("a", "add_header X 1;"),
                    Some("jo3l@ejemplo.com"),
                    "save"
                )
                .unwrap()
                .version,
            2
        );
        let list = history.list("a");
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].version, 2);
        assert_eq!(list[0].author.as_deref(), Some("jo3l@ejemplo.com"));
        assert_eq!(history.get("a", 1).unwrap().host.snippet, "");
    }

    #[test]
    fn cada_host_tiene_su_historial() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        history.record(&host("a", ""), None, "create");
        history.record(&host("b", ""), None, "create");
        assert_eq!(history.list("a").len(), 1);
        assert_eq!(history.list("b").len(), 1);
        assert!(history.list("c").is_empty());
    }

    #[test]
    fn borrar_el_host_borra_su_historial() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        history.record(&host("a", ""), None, "create");
        history.record(&host("b", ""), None, "create");
        history.purge("a");
        assert!(history.list("a").is_empty());
        assert_eq!(history.list("b").len(), 1);
        // El directorio desaparece, no se queda vacío.
        assert!(!dir.path().join("a").exists());
        // Un id peligroso no toca nada fuera del historial.
        history.purge("../../etc");
    }

    #[test]
    fn rechaza_ids_peligrosos() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        assert!(
            history
                .record(&host("../../etc", ""), None, "create")
                .is_none()
        );
        assert!(history.get("../x", 1).is_none());
    }

    #[test]
    fn conserva_solo_las_ultimas() {
        let dir = tempfile::tempdir().unwrap();
        let history = History::new(dir.path().to_path_buf());
        for i in 0..(KEEP + 5) {
            history.record(&host("a", &format!("# {i}")), None, "save");
        }
        let list = history.list("a");
        assert_eq!(list.len(), KEEP);
        assert_eq!(list[0].version, (KEEP + 5) as u64);
        assert!(history.get("a", 1).is_none());
    }
}
