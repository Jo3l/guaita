// SPDX-License-Identifier: GPL-3.0-only
//! Disk logging preferences and free-space reporting.
//!
//! Guaita is meant to run on minimal hardware (routers, USB disks). The nginx access logs
//! grow with traffic, so every log that can grow without bound can be switched off from the
//! panel. The panel also shows how much room is left on the partition that holds them.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// Files the core knows about, in the order the panel lists them.
pub const LOG_FILES: [(&str, &str); 4] = [
    ("access", "nginx-access.log"),
    ("error", "nginx-error.log"),
    ("traffic", "nginx-traffic.log"),
    ("stream", "stream-access.log"),
];

fn yes() -> bool {
    true
}

fn default_alert() -> u8 {
    90
}

/// What the user chose in Settings → Storage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogPrefs {
    /// `nginx-access.log`: the full access log (fastest growing file).
    #[serde(default = "yes")]
    pub access: bool,
    /// `nginx-traffic.log`: compact per-request lines folded into the dashboard history.
    #[serde(default = "yes")]
    pub traffic: bool,
    /// `stream-access.log`: layer 4 connections.
    #[serde(default = "yes")]
    pub stream: bool,
    /// `nginx-error.log`: warnings and errors. Small, but useful when something breaks.
    #[serde(default = "yes")]
    pub error: bool,
    /// Warn in the panel once the log partition is this used (percent).
    #[serde(default = "default_alert")]
    pub alert_percent: u8,
    /// `stats.json` and `ban-history.json`: the per-minute traffic series, the busiest paths
    /// and addresses of the last hour, and the bans that already happened. Default on, because
    /// a restart without it loses the dashboard; turning it off deletes what was written.
    #[serde(default = "yes")]
    pub history: bool,
}

impl Default for LogPrefs {
    fn default() -> Self {
        Self {
            access: true,
            traffic: true,
            stream: true,
            error: true,
            alert_percent: default_alert(),
            history: true,
        }
    }
}

impl LogPrefs {
    /// Whether the log identified by its panel key (`access`, `error`, `traffic`, `stream`)
    /// is written to disk.
    pub fn enabled(&self, key: &str) -> bool {
        match key {
            "access" => self.access,
            "error" => self.error,
            "traffic" => self.traffic,
            "stream" => self.stream,
            _ => true,
        }
    }

    pub fn normalize(mut self) -> Self {
        self.alert_percent = self.alert_percent.clamp(50, 95);
        self
    }
}

/// Preferences persisted as JSON next to the rest of the core state.
pub struct LogStore {
    path: PathBuf,
    inner: Mutex<LogPrefs>,
}

impl LogStore {
    pub fn load(path: &Path) -> Self {
        let prefs = fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<LogPrefs>(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            inner: Mutex::new(prefs),
        }
    }

    pub fn get(&self) -> LogPrefs {
        self.inner.lock().map(|p| p.clone()).unwrap_or_default()
    }

    pub fn set(&self, prefs: LogPrefs) -> Result<LogPrefs, String> {
        let prefs = prefs.normalize();
        let raw = serde_json::to_vec_pretty(&prefs).map_err(|e| e.to_string())?;
        if let Some(dir) = self.path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let tmp = self.path.with_extension("json.tmp");
        fs::write(&tmp, raw).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        if let Ok(mut inner) = self.inner.lock() {
            *inner = prefs.clone();
        }
        Ok(prefs)
    }
}

#[derive(Debug, Serialize)]
pub struct FileUsage {
    pub key: &'static str,
    pub name: &'static str,
    pub bytes: u64,
    pub enabled: bool,
}

/// Free space on the partition that holds the logs, plus what each file weighs.
#[derive(Debug, Serialize)]
pub struct Storage {
    pub path: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_percent: u8,
    pub alert_percent: u8,
    /// `ok`, `warning` or `critical`.
    pub level: &'static str,
    pub files: Vec<FileUsage>,
}

impl Storage {
    fn level(used_percent: u8, alert_percent: u8) -> &'static str {
        let critical_at = alert_percent.saturating_add(5).clamp(95, 99);
        if used_percent >= critical_at {
            "critical"
        } else if used_percent >= alert_percent {
            "warning"
        } else {
            "ok"
        }
    }
}

/// `(total, free for unprivileged users, available for unprivileged users)` in bytes.
fn fs_space(path: &Path) -> Option<(u64, u64, u64)> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let raw = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: `raw` is a valid NUL-terminated path and `stat` is owned and zeroed.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(raw.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    let unit = if stat.f_frsize > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    let total = (stat.f_blocks as u64).saturating_mul(unit);
    let free = (stat.f_bfree as u64).saturating_mul(unit);
    let avail = (stat.f_bavail as u64).saturating_mul(unit).min(total);
    Some((total, free, avail))
}

/// Usage of the log partition. Falls back to the parent directory and `/` when the log
/// directory does not exist yet (a fresh install, or an environment without `/data`).
pub fn disk_usage(log_dir: &Path, prefs: &LogPrefs) -> Option<Storage> {
    let (mount, (total, free, avail)) = fs_space(log_dir)
        .map(|space| (log_dir, space))
        .or_else(|| {
            log_dir
                .parent()
                .and_then(|parent| fs_space(parent).map(|space| (parent, space)))
        })
        .or_else(|| fs_space(Path::new("/")).map(|space| (Path::new("/"), space)))?;

    let used = total.saturating_sub(free);
    let used_percent = if total == 0 {
        0
    } else {
        ((used as u128 * 100 + total as u128 / 2) / total as u128).min(100) as u8
    };
    let files = LOG_FILES
        .iter()
        .map(|(key, name)| FileUsage {
            key,
            name,
            bytes: fs::metadata(log_dir.join(name))
                .map(|meta| meta.len())
                .unwrap_or(0),
            enabled: prefs.enabled(key),
        })
        .collect();

    Some(Storage {
        path: mount.display().to_string(),
        total_bytes: total,
        used_bytes: used,
        avail_bytes: avail,
        used_percent,
        alert_percent: prefs.alert_percent,
        level: Storage::level(used_percent, prefs.alert_percent),
        files,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_preferences_default_to_on() {
        let prefs: LogPrefs = serde_json::from_str(r#"{"access": false}"#).expect("json");
        assert!(!prefs.access);
        assert!(prefs.traffic && prefs.stream && prefs.error);
        assert_eq!(prefs.alert_percent, 90);
    }

    #[test]
    fn the_threshold_is_clamped_and_persisted() {
        let dir = tempfile::tempdir().expect("temp");
        let store = LogStore::load(&dir.path().join("logging.json"));
        let saved = store
            .set(LogPrefs {
                access: false,
                alert_percent: 200,
                ..LogPrefs::default()
            })
            .expect("save");
        assert_eq!(saved.alert_percent, 95);
        let reloaded = LogStore::load(&dir.path().join("logging.json"));
        assert!(!reloaded.get().access);
        assert_eq!(reloaded.get().alert_percent, 95);
    }

    #[test]
    fn each_key_points_to_its_log() {
        let prefs = LogPrefs {
            access: true,
            traffic: false,
            stream: true,
            error: false,
            alert_percent: 90,
            history: true,
        };
        assert!(prefs.enabled("access"));
        assert!(!prefs.enabled("traffic"));
        assert!(!prefs.enabled("error"));
        assert!(prefs.enabled("stream"));
    }

    #[test]
    fn reports_the_available_space() {
        let dir = tempfile::tempdir().expect("temp");
        fs::write(dir.path().join("nginx-access.log"), b"12345").expect("log");
        let storage = disk_usage(dir.path(), &LogPrefs::default()).expect("storage");
        assert!(storage.total_bytes > 0);
        assert!(storage.avail_bytes <= storage.total_bytes);
        assert!(storage.used_percent <= 100);
        let access = storage
            .files
            .iter()
            .find(|file| file.key == "access")
            .expect("access");
        assert_eq!(access.bytes, 5);
        assert!(access.enabled);
    }

    #[test]
    fn the_level_depends_on_the_threshold() {
        assert_eq!(Storage::level(10, 90), "ok");
        assert_eq!(Storage::level(90, 90), "warning");
        // The critical mark never falls below 95 %, even with a high threshold.
        assert_eq!(Storage::level(94, 90), "warning");
        assert_eq!(Storage::level(95, 90), "critical");
        assert_eq!(Storage::level(98, 95), "warning");
        assert_eq!(Storage::level(99, 95), "critical");
    }
}
