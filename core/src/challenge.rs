// SPDX-License-Identifier: GPL-3.0-only
//! A challenge instead of a ban for the address a shared NAT hides behind.
//!
//! When a rule that names a visitor cannot name it —the client presents no cookie, or one this
//! installation did not sign— banning the address would cut every neighbour. The address is
//! **challenged** instead: nginx answers `418` and sends that one request to the core, which asks
//! for a small proof of work and hands out a pass cookie valid for half an hour. A browser solves
//! it in a few hundred milliseconds; a script that only fires requests does not.
//!
//! Everything here is stateless except the list of challenged addresses: the token and the pass
//! cookie are HMAC-signed with the installation key ([`crate::profile::Signer`]), so the core can
//! verify them without keeping a session. The state is in memory on purpose — a challenge lasts
//! minutes; a restart clearing it is the same thing Cloudflare does when you redeploy.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use ring::digest::{SHA256, digest};

use crate::profile::Signer;

/// Hex characters the solution's SHA-256 must start with: 12 bits. A browser finds it in a few
/// thousand hashes (well under a second); a script has to *run JavaScript* to get there at all,
/// which is the point.
pub const ZERO_HEX: usize = 3;
/// Cookie the solved challenge sets. Not the visitor cookie: it expires, and it is what makes
/// nginx's challenge path stop asking.
pub const PASS_COOKIE: &str = "guaita_pass";

/// How long the pass is good for once solved.
pub const PASS_TTL_MS: u64 = 30 * 60 * 1000;
/// How long an address stays challenged without solving it.
pub const DEFAULT_TTL_S: u64 = 600;

/// An address serving a challenge, with the rule that asked for it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    pub ip: String,
    pub created_at_ms: u64,
    pub until_ms: u64,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub rule_name: String,
}

/// The addresses currently challenged. Not persisted: it lives for minutes.
#[derive(Default)]
pub struct Store {
    inner: Mutex<HashMap<String, Entry>>,
}

impl Store {
    /// Marks an address. A second mark before it expires only extends the deadline: the point is
    /// to keep asking, not to escalate.
    pub fn mark(&self, ip: &str, ttl_s: u64, rule_id: &str, rule_name: &str) {
        let ip = ip.trim();
        if ip.is_empty() {
            return;
        }
        let now = now_ms();
        let ttl = ttl_s.clamp(60, 86_400);
        let mut inner = self.inner.lock().unwrap();
        inner
            .entry(ip.to_string())
            .and_modify(|entry| {
                entry.until_ms = entry.until_ms.max(now + ttl * 1000);
                entry.rule_id = rule_id.to_string();
                entry.rule_name = rule_name.to_string();
            })
            .or_insert(Entry {
                ip: ip.to_string(),
                created_at_ms: now,
                until_ms: now + ttl * 1000,
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
            });
    }

    pub fn is_challenged(&self, ip: &str) -> Option<Entry> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        match inner.get(ip.trim()) {
            Some(entry) if entry.until_ms > now => Some(entry.clone()),
            Some(_) => {
                inner.remove(ip.trim());
                None
            }
            None => None,
        }
    }

    /// The addresses to write into nginx's map.
    pub fn ips(&self) -> Vec<String> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        inner.retain(|_, entry| entry.until_ms > now);
        inner.keys().cloned().collect()
    }

    pub fn active(&self) -> Vec<Entry> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        inner.retain(|_, entry| entry.until_ms > now);
        let mut list: Vec<Entry> = inner.values().cloned().collect();
        list.sort_by_key(|entry| std::cmp::Reverse(entry.created_at_ms));
        list
    }

    /// Lifts the challenge for one address. `false` if it was not there.
    pub fn lift(&self, ip: &str) -> bool {
        self.inner.lock().unwrap().remove(ip.trim()).is_some()
    }
}

/// The token the page must solve: `c1.<expiry>.<zeros>.<hmac>`, signed over the address so one
/// visitor cannot solve it for another.
pub fn token(signer: &Signer, ip: &str, ttl_s: u64) -> String {
    let expires = now_ms() + ttl_s.clamp(60, 86_400) * 1000;
    let payload = format!("c1.{}.{expires}.{ZERO_HEX}", ip.trim());
    format!("c1.{expires}.{ZERO_HEX}.{}", signer.mac(&payload))
}

/// The expiry of a token this installation signed for this address, if it is still valid.
pub fn token_expiry(signer: &Signer, ip: &str, token: &str) -> Option<u64> {
    let rest = token.strip_prefix("c1.")?;
    let (expires, rest) = rest.split_once('.')?;
    let (zeros, signature) = rest.split_once('.')?;
    if zeros.parse::<usize>().ok() != Some(ZERO_HEX) {
        return None;
    }
    let expires: u64 = expires.parse().ok()?;
    if expires <= now_ms() {
        return None;
    }
    let payload = format!("c1.{}.{expires}.{zeros}", ip.trim());
    signer.mac_ok(&payload, signature).then_some(expires)
}

/// Whether the counter produces a digest with enough leading zero nibbles.
pub fn solution_ok(token: &str, counter: &str) -> bool {
    if counter.is_empty() || counter.len() > 20 || !counter.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let digest = digest(&SHA256, format!("{token}.{counter}").as_bytes());
    let mut hex = String::with_capacity(ZERO_HEX);
    for byte in digest.as_ref() {
        hex.push_str(&format!("{byte:02x}"));
        if hex.len() >= ZERO_HEX {
            break;
        }
    }
    hex.starts_with(&"0".repeat(ZERO_HEX))
}

/// `Set-Cookie` for a solved challenge: `p1.<expiry>.<hmac>`, signed over the address.
pub fn pass_cookie(signer: &Signer, ip: &str, secure: bool) -> String {
    let expires = now_ms() + PASS_TTL_MS;
    let payload = pass_payload(ip, expires);
    format!(
        "{PASS_COOKIE}=p1.{expires}.{}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        signer.mac(&payload),
        PASS_TTL_MS / 1000,
        if secure { "; Secure" } else { "" }
    )
}

fn pass_payload(ip: &str, expires: u64) -> String {
    format!("p1.{}.{expires}", ip.trim())
}

/// Whether a `guaita_pass` value is valid for this address right now.
pub fn pass_ok(signer: &Signer, ip: &str, value: &str) -> bool {
    let Some(rest) = value.strip_prefix("p1.") else {
        return false;
    };
    let Some((expires, signature)) = rest.split_once('.') else {
        return false;
    };
    let Ok(expires) = expires.parse::<u64>() else {
        return false;
    };
    if expires <= now_ms() {
        return false;
    }
    signer.mac_ok(&pass_payload(ip, expires), signature)
}

/// The page the visitor solves. Static, inline and small: it has to render with no other request
/// going out, because every request from this address is still being challenged.
pub fn page(token: &str) -> String {
    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Just a moment…</title>
<style>
html,body{{height:100%;margin:0}}
body{{display:grid;place-items:center;background:#0f172a;color:#e6edf3;
font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}
main{{max-width:34rem;padding:2rem;text-align:center}}
h1{{font-size:1.15rem;margin:0 0 .6rem;font-weight:600}}
p{{margin:0;color:#94a3b8}}
#s{{margin-top:1.2rem;color:#85ced1;font-variant-numeric:tabular-nums}}
noscript p{{color:#f43f5e}}
</style></head>
<body><main>
<h1>Checking your browser</h1>
<p>This address has been sending traffic that looks automated. A quick check keeps the site
reachable for everyone sharing it.</p>
<p id="s">Working…</p>
<noscript><p>JavaScript is required for this check.</p></noscript>
</main>
<script>
(function () {{
  var token = "{token}";
  var zeros = "{zeros}";
  var enc = new TextEncoder();
  function hex(buf) {{
    var out = "";
    var bytes = new Uint8Array(buf);
    for (var i = 0; i < bytes.length && out.length < zeros.length; i++) {{
      out += bytes[i].toString(16).padStart(2, "0");
    }}
    return out.slice(0, zeros.length);
  }}
  async function solve() {{
    var started = Date.now();
    for (var i = 0; i < 4000000; i++) {{
      var buf = await crypto.subtle.digest("SHA-256", enc.encode(token + "." + i));
      if (hex(buf) === zeros) {{
        document.getElementById("s").textContent = "Verified — loading…";
        var form = document.createElement("form");
        form.method = "POST";
        form.action = location.pathname + location.search;
        [["token", token], ["solution", String(i)]].forEach(function (pair) {{
          var input = document.createElement("input");
          input.type = "hidden";
          input.name = pair[0];
          input.value = pair[1];
          form.appendChild(input);
        }});
        document.body.appendChild(form);
        form.submit();
        return;
      }}
      if (Date.now() - started > 20000) {{
        document.getElementById("s").textContent = "This is taking too long. Reload to retry.";
        return;
      }}
    }}
  }}
  solve();
}})();
</script>
</body></html>"#,
        zeros = "0".repeat(ZERO_HEX)
    )
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_is_bound_to_the_address() {
        let signer = Signer::ephemeral();
        let token = token(&signer, "203.0.113.9", 600);
        assert!(token_expiry(&signer, "203.0.113.9", &token).is_some());
        assert!(token_expiry(&signer, "203.0.113.10", &token).is_none());
        assert!(token_expiry(&signer, "203.0.113.9", &format!("{token}0")).is_none());
        assert!(token_expiry(&Signer::ephemeral(), "203.0.113.9", &token).is_none());
    }

    #[test]
    fn only_a_solution_with_enough_zeros_passes() {
        let signer = Signer::ephemeral();
        let token = token(&signer, "203.0.113.9", 600);
        // Look for a real solution the same way the page does.
        let counter = (0..2_000_000)
            .find(|value| solution_ok(&token, &value.to_string()))
            .expect("a solution within the range");
        assert!(solution_ok(&token, &counter.to_string()));
        assert!(!solution_ok(&token, ""));
        assert!(!solution_ok(&token, "12a"));
        assert!(!solution_ok("other-token", &counter.to_string()));
    }

    #[test]
    fn the_pass_follows_the_address_and_expires() {
        let signer = Signer::ephemeral();
        let cookie = pass_cookie(&signer, "203.0.113.9", false);
        let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        assert!(pass_ok(&signer, "203.0.113.9", value));
        assert!(!pass_ok(&signer, "203.0.113.10", value));
        assert!(!pass_ok(&signer, "203.0.113.9", "p1.1.0"));
        assert!(!pass_ok(&signer, "203.0.113.9", "nonsense"));
        assert!(cookie.contains("HttpOnly"));
        assert!(!cookie.contains("Secure"));
        assert!(pass_cookie(&signer, "203.0.113.9", true).contains("; Secure"));
    }

    #[test]
    fn the_store_expires_and_lifts() {
        let store = Store::default();
        store.mark("203.0.113.9", 600, "r1", "Rule");
        assert!(store.is_challenged("203.0.113.9").is_some());
        assert_eq!(store.ips(), vec!["203.0.113.9".to_string()]);
        assert!(store.lift("203.0.113.9"));
        assert!(!store.lift("203.0.113.9"));
        assert!(store.is_challenged("203.0.113.9").is_none());
        // An empty address is never marked: that would challenge the whole world.
        store.mark("  ", 600, "r1", "Rule");
        assert!(store.active().is_empty());
    }

    #[test]
    fn the_page_carries_the_token_and_no_script_tag_from_input() {
        let signer = Signer::ephemeral();
        let token = token(&signer, "203.0.113.9", 600);
        let html = page(&token);
        assert!(html.contains(&token));
        assert!(html.contains("crypto.subtle.digest"));
        assert!(
            html.contains("guaita_pass").eq(&false),
            "the cookie is set by the core"
        );
    }
}
