// SPDX-License-Identifier: GPL-3.0-only
//! Daily configuration backup: the JSON files of `/data` copied into `/data/backups` with owner-only
//! permissions, seven copies kept. Stats and ban history are left out: they are rebuilt or large
//! and the backup is meant to restore the configuration, not the traffic.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const KEEP: usize = 7;
const SKIP: [&str; 2] = ["stats.json", "ban-history.json"];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

fn stamp(ms: u64) -> String {
    // UTC YYYYMMDD-HHMMSS without pulling in a date crate.
    let secs = ms / 1000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (year, month, day) = civil_from_days(days as i64);
    format!("{year:04}{month:02}{day:02}-{h:02}{m:02}{s:02}")
}

/// Howard Hinnant's days-to-civil algorithm; days since 1970-01-01.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

fn chmod(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// Copies the configuration files of `data_dir` into a fresh timestamped directory under
/// `<data_dir>/backups`, then prunes everything older than [`KEEP`] copies.
pub fn run_once(data_dir: &Path) -> Result<PathBuf, String> {
    let root = data_dir.join("backups");
    std::fs::create_dir_all(&root).map_err(|err| format!("backups: {err}"))?;
    chmod(&root, 0o700);
    let mut name = stamp(now_ms());
    let mut target = root.join(&name);
    if target.exists() {
        name.push_str(&format!("-{}", now_ms() % 1000));
        target = root.join(&name);
    }
    let tmp = root.join(format!(".tmp-{name}"));
    std::fs::create_dir_all(&tmp).map_err(|err| format!("backups: {err}"))?;
    chmod(&tmp, 0o700);
    let entries = std::fs::read_dir(data_dir).map_err(|err| format!("backups: {err}"))?;
    let mut copied = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".json") || SKIP.contains(&name) {
            continue;
        }
        let dest = tmp.join(name);
        std::fs::copy(&path, &dest).map_err(|err| format!("backups: copy {name}: {err}"))?;
        chmod(&dest, 0o600);
        copied += 1;
    }
    if copied == 0 {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err("backups: there is no JSON configuration to copy".into());
    }
    std::fs::rename(&tmp, &target).map_err(|err| format!("backups: {err}"))?;
    prune(&root, KEEP)?;
    Ok(target)
}

/// Keeps the newest `keep` backup directories and removes the rest.
pub fn prune(root: &Path, keep: usize) -> Result<(), String> {
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .map_err(|err| format!("backups: {err}"))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.is_dir()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| !name.starts_with('.'))
        })
        .collect();
    dirs.sort();
    if dirs.len() > keep {
        for old in &dirs[..dirs.len() - keep] {
            let _ = std::fs::remove_dir_all(old);
        }
    }
    Ok(())
}

/// Summary for the storage panel: newest timestamp, copies kept and where they live.
pub fn summary(data_dir: &Path) -> serde_json::Value {
    let root = data_dir.join("backups");
    let mut names: Vec<String> = std::fs::read_dir(&root)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.is_dir())
                .filter_map(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .filter(|name| !name.starts_with('.'))
                        .map(str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort();
    serde_json::json!({
        "dir": root.display().to_string(),
        "count": names.len(),
        "last": names.last(),
        "keep": KEEP,
    })
}

/// Daily copy in the background. The first one runs after a short delay so boot stays fast.
pub async fn backup_loop(data_dir: PathBuf) {
    let mut first = true;
    loop {
        if first {
            tokio::time::sleep(Duration::from_secs(30)).await;
        } else {
            tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
        }
        first = false;
        match run_once(&data_dir) {
            Ok(path) => tracing::info!(backup = %path.display(), "configuration backup written"),
            Err(err) => tracing::warn!(error = %err, "could not write the configuration backup"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_configuration_without_stats_and_rotates_to_seven() {
        let dir = std::env::temp_dir().join(format!("guaita-backup-{}", now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hosts.json"), "{}").unwrap();
        std::fs::write(dir.join("stats.json"), "big").unwrap();
        std::fs::write(dir.join("ban-history.json"), "big").unwrap();
        std::fs::write(dir.join("notes.txt"), "x").unwrap();
        let backup = run_once(&dir).expect("backup");
        assert!(backup.join("hosts.json").is_file());
        assert!(!backup.join("stats.json").exists());
        assert!(!backup.join("ban-history.json").exists());
        assert!(!backup.join("notes.txt").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(backup.join("hosts.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Ten fake older copies; prune keeps the newest seven.
        let root = dir.join("backups");
        for i in 0..10 {
            std::fs::create_dir_all(root.join(format!("2026010{i}-000000"))).unwrap();
        }
        prune(&root, KEEP).unwrap();
        let left = summary(&dir);
        assert_eq!(left["count"], KEEP);
        assert!(left["last"].as_str().unwrap() > "20260109-000000");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn timestamps_are_utc_and_readable() {
        assert_eq!(stamp(0), "19700101-000000");
        assert_eq!(stamp(1_700_000_000_000), "20231114-221320");
    }
}
