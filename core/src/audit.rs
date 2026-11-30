// SPDX-License-Identifier: GPL-3.0-only
//! Global audit trail: append-only JSONL with a bounded in-memory ring for the panel.
//! It answers "who changed what": logins, host saves, certificates, access, network, rules.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

const MAX_MEMORY: usize = 500;
const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub at_ms: u64,
    /// Panel user that performed the action; `None` for background work (renewals).
    pub user: Option<String>,
    /// Short verb: `login`, `host.save`, `cert.issue`...
    pub action: String,
    /// What it acted on (host id, user name, path).
    pub target: String,
    /// Human detail (hostname, method and path...).
    pub detail: String,
    pub ip: String,
}

pub struct AuditLog {
    path: PathBuf,
    inner: Mutex<VecDeque<AuditEntry>>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

impl AuditLog {
    /// Loads the last [`MAX_MEMORY`] entries so the panel has history right after a restart.
    pub fn load(path: &Path) -> Self {
        let mut entries = VecDeque::new();
        if let Ok(raw) = std::fs::read_to_string(path) {
            let lines: Vec<&str> = raw.lines().collect();
            for line in lines.iter().rev().take(MAX_MEMORY).rev() {
                if let Ok(entry) = serde_json::from_str::<AuditEntry>(line) {
                    entries.push_back(entry);
                }
            }
        }
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(entries),
        }
    }

    pub fn record(&self, user: Option<&str>, action: &str, target: &str, detail: &str, ip: &str) {
        let entry = AuditEntry {
            at_ms: now_ms(),
            user: user.map(|value| value.to_string()),
            action: action.chars().take(64).collect(),
            target: target.chars().take(120).collect(),
            detail: detail.chars().take(300).collect(),
            ip: ip.chars().take(64).collect(),
        };
        if let Ok(mut entries) = self.inner.lock() {
            entries.push_back(entry.clone());
            while entries.len() > MAX_MEMORY {
                entries.pop_front();
            }
        }
        self.append(&entry);
    }

    fn append(&self, entry: &AuditEntry) {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        // One rotation keeps the file bounded without a dependency.
        if std::fs::metadata(&self.path)
            .map(|meta| meta.len() > MAX_BYTES)
            .unwrap_or(false)
        {
            let rotated = self.path.with_extension("jsonl.1");
            std::fs::rename(&self.path, rotated).ok();
        }
        let Ok(line) = serde_json::to_string(entry) else {
            return;
        };
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(file, "{line}");
        }
    }

    /// Newest first, for the panel.
    pub fn list(&self, limit: usize) -> Vec<AuditEntry> {
        let limit = limit.clamp(1, MAX_MEMORY);
        match self.inner.lock() {
            Ok(entries) => entries.iter().rev().take(limit).cloned().collect(),
            Err(_) => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guarda_y_devuelve_las_ultimas_entradas() {
        let path = std::env::temp_dir().join(format!("guaita-audit-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let log = AuditLog::load(&path);
        log.record(
            Some("dev@local"),
            "host.save",
            "app",
            "app.local",
            "10.0.0.2",
        );
        log.record(None, "cert.renew", "app", "example", "127.0.0.1");

        let entries = log.list(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "cert.renew");
        assert_eq!(entries[1].user.as_deref(), Some("dev@local"));

        // A new instance loads the file, so the trail survives a restart.
        let reloaded = AuditLog::load(&path);
        assert_eq!(reloaded.list(10).len(), 2);
        let _ = std::fs::remove_file(&path);
    }
}
