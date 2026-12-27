// SPDX-License-Identifier: GPL-3.0-only
//! Kernel enforcement for bans: an nftables set with `timeout`, so a blocked address is dropped
//! before nginx sees it and the entry expires on its own.
//!
//! Opt-in and guarded on purpose. It only makes sense when the client's address actually reaches
//! this process: behind Cloudflare Tunnel (or any other proxy) the packets come from the proxy, so
//! a kernel ban would cut the proxy — that is, everybody. `guard` refuses in that case instead of
//! letting the panel do something irreversible.
//!
//! What is enforced: TCP to the public HTTP ports, and only **public** addresses ever enter the set.
//! The administration port is never filtered, so the operator cannot be locked out by a rule.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::rules::Ban;

pub const TABLE: &str = "guaita";
pub const SET4: &str = "banned4";
pub const SET6: &str = "banned6";
pub const CHAIN: &str = "input";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FirewallPrefs {
    #[serde(default)]
    pub enabled: bool,
}

/// Why it cannot be turned on, if it cannot.
#[derive(Debug, Clone, Serialize)]
pub struct Guard {
    pub blocked: bool,
    pub reason: String,
}

pub struct FirewallStore {
    path: PathBuf,
    prefs: Mutex<FirewallPrefs>,
    /// `nft` from the image; the tests point it at a script that records the call.
    tool: String,
    last_error: Mutex<Option<String>>,
}

/// Why the kernel sink cannot be used, in a shape the panel can turn into a sentence.
#[derive(Debug, Clone, Serialize)]
pub struct Unavailable {
    /// `missing` (no binary), `permission` (no NET_ADMIN, or not root), `kernel` (netlink refused)
    /// or `error` (anything else, with `detail`).
    pub kind: &'static str,
    /// What `nft` said, verbatim: it goes to the panel as the diagnostic line.
    pub detail: String,
    /// Whether this process actually holds `CAP_NET_ADMIN`. Measured, not assumed: it is what
    /// separates "add the capability" from "the capability is here and the kernel still says no",
    /// which are different problems with different owners.
    pub net_admin: bool,
    /// Effective uid 0? `nft` also refuses for a non-root user with the capability dropped.
    pub root: bool,
}

/// `CAP_NET_ADMIN` is bit 12 of the effective set in `/proc/self/status`.
fn has_net_admin(mask: u64) -> bool {
    mask & (1 << 12) != 0
}

/// (net_admin, root) as this process really is.
fn self_caps() -> (bool, bool) {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let mut net_admin = false;
    let mut root = false;
    for line in status.lines() {
        if let Some(mask) = line.strip_prefix("CapEff:") {
            net_admin = u64::from_str_radix(mask.trim(), 16).is_ok_and(has_net_admin);
        }
        if let Some(uids) = line.strip_prefix("Uid:") {
            root = uids.split_whitespace().next() == Some("0");
        }
    }
    (net_admin, root)
}

impl FirewallStore {
    pub fn load(path: &Path, tool: &str) -> Self {
        let prefs: FirewallPrefs = fs::read(path)
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            prefs: Mutex::new(prefs),
            tool: tool.to_string(),
            last_error: Mutex::new(None),
        }
    }

    pub fn enabled(&self) -> bool {
        self.prefs
            .lock()
            .map(|prefs| prefs.enabled)
            .unwrap_or(false)
    }

    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|error| error.clone())
    }

    pub fn set_enabled(&self, enabled: bool) -> Result<(), String> {
        let raw =
            serde_json::to_vec_pretty(&FirewallPrefs { enabled }).map_err(|e| e.to_string())?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        file.write_all(&raw).map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp, &self.path).map_err(|e| e.to_string())?;
        if let Ok(mut prefs) = self.prefs.lock() {
            prefs.enabled = enabled;
        }
        Ok(())
    }

    /// Whether the tool is there and the kernel lets us write.
    pub fn available(&self) -> bool {
        self.probe().is_ok()
    }

    /// The same question with the reason when the answer is no. The panel used to say "missing or
    /// no NET_ADMIN" for every failure, which is wrong for the one that matters in practice: a
    /// kernel that answers `Invalid argument` has `nft` and refuses the netfilter subsystem anyway
    /// (a user namespace, a kernel without `nf_tables`, gVisor/WSL). Telling the operator to add a
    /// capability they already have wastes their evening.
    pub fn probe(&self) -> Result<(), Unavailable> {
        match self.run(&["list", "tables"]) {
            Ok(_) => Ok(()),
            Err(text) => {
                let lower = text.to_lowercase();
                let kind = if lower.contains("no such file or directory") {
                    "missing"
                } else if lower.contains("operation not permitted")
                    || lower.contains("you must be root")
                {
                    "permission"
                } else if lower.contains("cache initialization failed")
                    || lower.contains("invalid argument")
                    || lower.contains("protocol not supported")
                    || lower.contains("function not implemented")
                {
                    "kernel"
                } else {
                    "error"
                };
                let (net_admin, root) = self_caps();
                Err(Unavailable {
                    kind,
                    detail: text,
                    net_admin,
                    root,
                })
            }
        }
    }

    /// Refuses when the traffic does not come from the client: a kernel ban would cut the proxy.
    pub fn guard(&self, tunnel_enabled: bool, tunnel_hosts: usize) -> Guard {
        if tunnel_enabled {
            return Guard {
                blocked: true,
                reason:
                    "the Cloudflare Tunnel is on: every request arrives from cloudflared, so a \
                         kernel ban would cut the tunnel and with it every visitor. Use the edge \
                         ban, or the feed at the router."
                        .to_string(),
            };
        }
        if tunnel_hosts > 0 {
            return Guard {
                blocked: true,
                reason: "some hosts are published through the tunnel, so their traffic comes from \
                         cloudflared: a kernel ban would cut them for everybody."
                    .to_string(),
            };
        }
        Guard {
            blocked: false,
            reason: String::new(),
        }
    }

    /// Creates the table, sets and chain once; then replaces the rules and the set contents in one
    /// transaction, so the kernel never sees a half-written state.
    pub fn apply(&self, bans: &[Ban], ports: &[u16]) -> Result<usize, String> {
        self.ensure_table()?;
        let (v4, v6) = split_public(bans);
        let mut script = String::new();
        script.push_str(&format!("flush chain inet {TABLE} {CHAIN}\n"));
        script.push_str(&format!(
            "add rule inet {TABLE} {CHAIN} iif \"lo\" return\n"
        ));
        if !ports.is_empty() {
            let list = ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            script.push_str(&format!(
                "add rule inet {TABLE} {CHAIN} ip saddr @{SET4} tcp dport {{ {list} }} drop\n"
            ));
            script.push_str(&format!(
                "add rule inet {TABLE} {CHAIN} ip6 saddr @{SET6} tcp dport {{ {list} }} drop\n"
            ));
        }
        script.push_str(&format!("flush set inet {TABLE} {SET4}\n"));
        script.push_str(&format!("flush set inet {TABLE} {SET6}\n"));
        if !v4.is_empty() {
            script.push_str(&format!(
                "add element inet {TABLE} {SET4} {{ {} }}\n",
                elements(&v4)
            ));
        }
        if !v6.is_empty() {
            script.push_str(&format!(
                "add element inet {TABLE} {SET6} {{ {} }}\n",
                elements(&v6)
            ));
        }
        let count = v4.len() + v6.len();
        self.run_script(&script)?;
        Ok(count)
    }

    /// Adds one entry without rewriting the set: what happens on every ban.
    pub fn ban(&self, ip: &str, ttl_s: i64) -> Result<(), String> {
        let Some((set, ip)) = public_entry(ip) else {
            return Ok(());
        };
        let script = format!(
            "add element inet {TABLE} {set} {{ {ip} timeout {}s }}\n",
            ttl_s.max(1)
        );
        self.run_script(&script)
    }

    pub fn unban(&self, ip: &str) -> Result<(), String> {
        let Some((set, ip)) = public_entry(ip) else {
            return Ok(());
        };
        let script = format!("delete element inet {TABLE} {set} {{ {ip} }}\n");
        // Deleting an entry that is already gone (expired) is not an error worth reporting.
        match self.run_script(&script) {
            Ok(()) => Ok(()),
            Err(err) if err.contains("No such file or directory") => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// Turning the sink off leaves no trace: the sets are emptied and the table removed.
    pub fn remove_table(&self) -> Result<(), String> {
        match self.run(&["delete", "table", "inet", TABLE]) {
            Ok(_) => Ok(()),
            // Already gone (never created, or removed by hand) is not a failure.
            Err(err) if err.contains("No such file or directory") => Ok(()),
            Err(err) => Err(err),
        }
    }

    /// The panic button: the kernel forgets every ban now, whatever the expiry says.
    pub fn flush(&self) -> Result<(), String> {
        let script = format!("flush set inet {TABLE} {SET4}\nflush set inet {TABLE} {SET6}\n");
        self.run_script(&script)
    }

    fn ensure_table(&self) -> Result<(), String> {
        if self.run(&["list", "table", "inet", TABLE]).is_ok() {
            return Ok(());
        }
        let script = format!(
            "table inet {TABLE} {{\n\
             \tset {SET4} {{ type ipv4_addr; flags interval, timeout; }}\n\
             \tset {SET6} {{ type ipv6_addr; flags interval, timeout; }}\n\
             \tchain {CHAIN} {{ type filter hook input priority -10; policy accept; }}\n\
             }}\n"
        );
        self.run_script(&script)
    }

    fn run(&self, args: &[&str]) -> Result<String, String> {
        let output = match Command::new(&self.tool).args(args).output() {
            Ok(output) => output,
            Err(err) => return Err(self.remember(format!("{}: {err}", self.tool))),
        };
        if !output.status.success() {
            let text = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if let Ok(mut last) = self.last_error.lock() {
                *last = Some(text.clone());
            }
            return Err(text);
        }
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    }

    /// Keeps a failure for the panel and hands it back to the caller.
    fn remember(&self, message: String) -> String {
        if let Ok(mut last) = self.last_error.lock() {
            *last = Some(message.clone());
        }
        message
    }

    fn run_script(&self, script: &str) -> Result<(), String> {
        let mut child = Command::new(&self.tool)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| self.remember(format!("{}: {err}", self.tool)))?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|e| e.to_string())?;
        }
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        if !output.status.success() {
            let text = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let text = if text.is_empty() {
                format!("{} exited with {}", self.tool, output.status)
            } else {
                text
            };
            if let Ok(mut last) = self.last_error.lock() {
                *last = Some(text.clone());
            }
            return Err(text);
        }
        if let Ok(mut last) = self.last_error.lock() {
            *last = None;
        }
        Ok(())
    }
}

/// `(set, ip)` for a public address; `None` when it is private, loopback or unparsable, because a
/// kernel ban there would cut the LAN or the operator.
fn public_entry(ip: &str) -> Option<(&'static str, String)> {
    // Accepts an address, an IPv6 /64 and a community CIDR prefix; rejects anything private,
    // loopback, reserved or so wide that a kernel ban would cut the LAN or the internet itself.
    let target = crate::rules::normalize_community_target(ip).ok()?;
    if target.contains(':') {
        Some((SET6, target))
    } else {
        Some((SET4, target))
    }
}

/// One set entry: the address and the seconds it has left.
type Entry = (String, i64);

fn split_public(bans: &[Ban]) -> (Vec<Entry>, Vec<Entry>) {
    let now = now_ms();
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for ban in bans {
        let Some((set, ip)) = public_entry(&ban.ip) else {
            continue;
        };
        let ttl = (ban.until_ms.saturating_sub(now) / 1000).max(1) as i64;
        if set == SET6 {
            v6.push((ip, ttl));
        } else {
            v4.push((ip, ttl));
        }
    }
    (v4, v6)
}

fn elements(rows: &[Entry]) -> String {
    rows.iter()
        .map(|(ip, ttl)| format!("{ip} timeout {ttl}s"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn ban(ip: &str, until_ms: u64) -> Ban {
        Ban {
            ip: ip.to_string(),
            host_id: "web".to_string(),
            rule_id: "login-bruteforce".to_string(),
            rule_name: "Login brute force".to_string(),
            reason: "3 failures".to_string(),
            manual: false,
            created_at_ms: 0,
            until_ms,
            strikes: 1,
            evidence: Vec::new(),
        }
    }

    /// A fake `nft` that records its arguments and the script it was given.
    fn fake_nft(dir: &Path) -> (PathBuf, PathBuf) {
        let log = dir.join("nft.log");
        let seen = dir.join("nft.scripts");
        let script = dir.join("nft");
        let body = format!(
            "#!/bin/sh\n\
             echo \"$*\" >> {}\n\
             if [ \"$1\" = \"list\" ]; then\n\
               if [ -f {}.table ]; then exit 0; else echo \"No such file or directory\" >&2; exit 1; fi\n\
             fi\n\
             if [ \"$1\" = \"-f\" ]; then\n\
               cat >> {}\n\
               if grep -q '^table inet' {}; then touch {}.table; fi\n\
             fi\n\
             exit 0\n",
            log.display(),
            seen.display(),
            seen.display(),
            seen.display(),
            seen.display(),
        );
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o755)
            .open(&script)
            .expect("fake nft");
        file.write_all(body.as_bytes()).expect("write");
        (script, seen)
    }

    #[test]
    fn only_public_addresses_ever_reach_the_kernel() {
        assert!(public_entry("203.0.113.5").is_some());
        assert!(public_entry("2001:db8::1").is_some());
        // Private, loopback and garbage are refused: the LAN and the operator stay reachable.
        assert!(public_entry("192.168.1.10").is_none());
        assert!(public_entry("127.0.0.1").is_none());
        assert!(public_entry("10.0.0.7").is_none());
        assert!(public_entry("not-an-ip").is_none());
    }

    #[test]
    fn the_guard_refuses_when_a_proxy_is_in_front() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FirewallStore::load(&dir.path().join("firewall.json"), "nft");
        assert!(!store.guard(false, 0).blocked);
        let tunnel = store.guard(true, 0);
        assert!(tunnel.blocked);
        assert!(tunnel.reason.contains("Cloudflare Tunnel"));
        let published = store.guard(false, 2);
        assert!(published.blocked);
        assert!(published.reason.contains("tunnel"));
    }

    #[test]
    fn applying_writes_one_script_with_the_timeouts_and_the_public_ports_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tool, seen) = fake_nft(dir.path());
        let store = FirewallStore::load(&dir.path().join("firewall.json"), tool.to_str().unwrap());
        let bans = vec![
            ban("203.0.113.5", now_ms() + 3_600_000),
            ban("192.168.1.10", now_ms() + 3_600_000),
            ban("2001:db8::1", now_ms() + 60_000),
        ];
        let applied = store.apply(&bans, &[80, 443]).expect("apply");
        // The private one is not applied even though it is banned at the edge.
        assert_eq!(applied, 2);
        let text = fs::read_to_string(&seen).expect("script");
        assert!(
            text.contains("add rule inet guaita input iif \"lo\" return"),
            "{text}"
        );
        assert!(
            text.contains("ip saddr @banned4 tcp dport { 80, 443 } drop"),
            "{text}"
        );
        assert!(
            text.contains("ip6 saddr @banned6 tcp dport { 80, 443 } drop"),
            "{text}"
        );
        assert!(text.contains("flush set inet guaita banned4"), "{text}");
        assert!(text.contains("203.0.113.5 timeout"), "{text}");
        assert!(text.contains("2001:db8::/64 timeout"), "{text}");
        assert!(!text.contains("192.168.1.10"), "{text}");
        // The administration port is never in the rules.
        assert!(!text.contains("8090"), "{text}");
        // The table is created once and reused.
        let created = fs::read_to_string(&seen).expect("script");
        assert_eq!(created.matches("table inet guaita {").count(), 1);
    }

    #[test]
    fn a_single_ban_is_added_without_rewriting_the_set() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tool, seen) = fake_nft(dir.path());
        let store = FirewallStore::load(&dir.path().join("firewall.json"), tool.to_str().unwrap());
        store.ban("203.0.113.9", 3600).expect("ban");
        store.ban("192.168.1.10", 3600).expect("private ban");
        let text = fs::read_to_string(&seen).expect("script");
        assert!(
            text.contains("add element inet guaita banned4 { 203.0.113.9 timeout 3600s }"),
            "{text}"
        );
        assert!(!text.contains("192.168.1.10"), "{text}");

        store.unban("203.0.113.9").expect("unban");
        let text = fs::read_to_string(&seen).expect("script");
        assert!(
            text.contains("delete element inet guaita banned4 { 203.0.113.9 }"),
            "{text}"
        );
    }

    #[test]
    fn turning_it_off_removes_the_table() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tool, _seen) = fake_nft(dir.path());
        let store = FirewallStore::load(&dir.path().join("firewall.json"), tool.to_str().unwrap());
        store.apply(&[], &[80]).expect("apply");
        store.remove_table().expect("remove");
        // And removing it twice is not an error.
        store.remove_table().expect("remove again");
    }

    /// A store whose `nft` exists but refuses with `message`, so the classification can be checked.
    fn nft_saying(dir: &Path, message: &str) -> FirewallStore {
        let script = dir.join("nft-denied");
        fs::write(
            &script,
            format!("#!/bin/sh\nprintf '%s\\n' {message} >&2\nexit 1\n"),
        )
        .expect("write");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("chmod");
        FirewallStore::load(&dir.join("firewall.json"), script.to_str().expect("path"))
    }

    #[test]
    fn the_effective_set_tells_whether_net_admin_is_held() {
        // Docker's default set (no NET_ADMIN) and one with it, as `/proc/self/status` prints them.
        assert!(!has_net_admin(0x0000_0000_a804_25fb));
        assert!(
            has_net_admin(0x0000_0000_a804_35fb),
            "bit 12 is CAP_NET_ADMIN"
        );
    }

    #[test]
    fn a_refusal_names_the_cause_and_not_the_symptom() {
        let dir = tempfile::tempdir().expect("tempdir");
        let permission = nft_saying(
            dir.path(),
            "'Operation not permitted (you must be root)\nnetlink: Error: cache initialization failed: Operation not permitted'",
        );
        let reason = permission.probe().expect_err("no NET_ADMIN");
        assert_eq!(reason.kind, "permission", "{reason:?}");
        assert!(
            reason.detail.contains("cache initialization failed"),
            "the raw line is kept"
        );
        assert!(!permission.available());

        // The one that matters: `nft` runs and the kernel still says no. Telling the operator to
        // add a capability they already have would send them the wrong way.
        let refused = nft_saying(
            dir.path(),
            "'netlink: Error: cache initialization failed: Invalid argument'",
        );
        assert_eq!(
            refused.probe().expect_err("the kernel says no").kind,
            "kernel"
        );

        let missing = FirewallStore::load(dir.path().join("f.json").as_path(), "/nonexistent/nft");
        assert_eq!(missing.probe().expect_err("no binary").kind, "missing");

        let other = nft_saying(dir.path(), "'something else went wrong'");
        assert_eq!(other.probe().expect_err("other").kind, "error");
    }

    #[test]
    fn a_missing_tool_is_reported_and_the_store_survives() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = FirewallStore::load(&dir.path().join("firewall.json"), "/nonexistent/nft");
        assert!(!store.available());
        let err = store.apply(&[], &[80]).expect_err("no tool");
        assert!(err.contains("/nonexistent/nft"), "{err}");
        assert!(store.last_error().is_some());
    }

    #[test]
    fn the_preference_survives_a_restart_and_is_private() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("firewall.json");
        let store = FirewallStore::load(&path, "nft");
        assert!(!store.enabled());
        store.set_enabled(true).expect("save");
        assert!(store.enabled());
        assert!(FirewallStore::load(&path, "nft").enabled());
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_ban_that_ran_out_gets_a_second_not_a_negative_timeout() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (tool, seen) = fake_nft(dir.path());
        let store = FirewallStore::load(&dir.path().join("firewall.json"), tool.to_str().unwrap());
        store
            .apply(&[ban("203.0.113.5", 1_000)], &[80])
            .expect("apply");
        let text = fs::read_to_string(&seen).expect("script");
        assert!(text.contains("203.0.113.5 timeout 1s"), "{text}");
    }
}
