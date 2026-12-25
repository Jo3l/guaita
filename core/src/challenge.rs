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

/// An address or a visitor serving a challenge, with the rule that asked for it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct Entry {
    /// The address: the client that was challenged, or the one the visitor was seen from.
    pub ip: String,
    /// The visitor id, empty for an address challenge.
    #[serde(default)]
    pub visitor: String,
    pub created_at_ms: u64,
    pub until_ms: u64,
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub rule_name: String,
}

/// The challenged addresses and the challenged visitors, kept apart: an address challenge covers
/// everyone behind it, a visitor challenge only the browser that earned it.
#[derive(Default)]
struct Entries {
    ips: HashMap<String, Entry>,
    visitors: HashMap<String, Entry>,
}

/// The addresses and visitors currently challenged. Not persisted: it lives for minutes.
#[derive(Default)]
pub struct Store {
    inner: Mutex<Entries>,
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
            .ips
            .entry(ip.to_string())
            .and_modify(|entry| {
                entry.until_ms = entry.until_ms.max(now + ttl * 1000);
                entry.rule_id = rule_id.to_string();
                entry.rule_name = rule_name.to_string();
            })
            .or_insert(Entry {
                ip: ip.to_string(),
                visitor: String::new(),
                created_at_ms: now,
                until_ms: now + ttl * 1000,
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
            });
    }

    /// Marks a visitor. The address is kept only for the panel: the challenge follows the cookie,
    /// so the neighbours behind the same address keep browsing. An empty id falls back to the
    /// address challenge, which is what a cookie-less client gets.
    pub fn mark_visitor(
        &self,
        visitor: &str,
        ip: &str,
        ttl_s: u64,
        rule_id: &str,
        rule_name: &str,
    ) {
        let visitor = visitor.trim();
        if visitor.is_empty() {
            return self.mark(ip, ttl_s, rule_id, rule_name);
        }
        let now = now_ms();
        let ttl = ttl_s.clamp(60, 86_400);
        let mut inner = self.inner.lock().unwrap();
        inner
            .visitors
            .entry(visitor.to_string())
            .and_modify(|entry| {
                entry.ip = ip.trim().to_string();
                entry.until_ms = entry.until_ms.max(now + ttl * 1000);
                entry.rule_id = rule_id.to_string();
                entry.rule_name = rule_name.to_string();
            })
            .or_insert(Entry {
                ip: ip.trim().to_string(),
                visitor: visitor.to_string(),
                created_at_ms: now,
                until_ms: now + ttl * 1000,
                rule_id: rule_id.to_string(),
                rule_name: rule_name.to_string(),
            });
    }

    pub fn is_challenged(&self, ip: &str) -> Option<Entry> {
        live(&mut self.inner.lock().unwrap().ips, ip.trim())
    }

    /// The challenge in force for a visitor id, if any.
    pub fn visitor_challenged(&self, visitor: &str) -> Option<Entry> {
        if visitor.trim().is_empty() {
            return None;
        }
        live(&mut self.inner.lock().unwrap().visitors, visitor.trim())
    }

    /// The challenge a request has to answer: the visitor's or the address's, whichever lasts
    /// longer. `None` when neither is challenged.
    pub fn entry_for(&self, ip: &str, visitor: &str) -> Option<Entry> {
        let mut inner = self.inner.lock().unwrap();
        let by_ip = live(&mut inner.ips, ip.trim());
        let by_visitor = if visitor.trim().is_empty() {
            None
        } else {
            live(&mut inner.visitors, visitor.trim())
        };
        match (by_ip, by_visitor) {
            (Some(a), Some(b)) => Some(if a.until_ms >= b.until_ms { a } else { b }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// The addresses to write into nginx's challenge map.
    pub fn ips(&self) -> Vec<String> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        inner.ips.retain(|_, entry| entry.until_ms > now);
        inner.ips.keys().cloned().collect()
    }

    /// The visitor ids to write into nginx's challenge map.
    pub fn visitors(&self) -> Vec<String> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        inner.visitors.retain(|_, entry| entry.until_ms > now);
        inner.visitors.keys().cloned().collect()
    }

    pub fn active(&self) -> Vec<Entry> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        inner.ips.retain(|_, entry| entry.until_ms > now);
        inner.visitors.retain(|_, entry| entry.until_ms > now);
        let mut list: Vec<Entry> = inner
            .ips
            .values()
            .chain(inner.visitors.values())
            .cloned()
            .collect();
        list.sort_by_key(|entry| std::cmp::Reverse(entry.created_at_ms));
        list
    }

    /// Lifts the challenge of an address or a visitor. `false` if it was not there.
    pub fn lift(&self, id: &str) -> bool {
        let id = id.trim();
        let mut inner = self.inner.lock().unwrap();
        let by_ip = inner.ips.remove(id).is_some();
        let by_visitor = inner.visitors.remove(id).is_some();
        by_ip || by_visitor
    }
}

/// The live entry for a key, expiring it on the way out.
fn live(map: &mut HashMap<String, Entry>, key: &str) -> Option<Entry> {
    let now = now_ms();
    match map.get(key) {
        Some(entry) if entry.until_ms > now => Some(entry.clone()),
        Some(_) => {
            map.remove(key);
            None
        }
        None => None,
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

/// `Set-Cookie` for a solved challenge: `p1.<expiry>.<hmac>`, signed over the visitor (when the
/// request carries one) and the address. A pass for one browser does not serve another, and one
/// issued to an address does not travel to a different address.
pub fn pass_cookie(signer: &Signer, visitor: &str, ip: &str, secure: bool) -> String {
    let expires = now_ms() + PASS_TTL_MS;
    let payload = pass_payload(visitor, ip, expires);
    format!(
        "{PASS_COOKIE}=p1.{expires}.{}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}{}",
        signer.mac(&payload),
        PASS_TTL_MS / 1000,
        if secure { "; Secure" } else { "" }
    )
}

fn pass_payload(visitor: &str, ip: &str, expires: u64) -> String {
    let visitor = if visitor.trim().is_empty() {
        "-"
    } else {
        visitor.trim()
    };
    format!("p1.{visitor}.{}.{expires}", ip.trim())
}

/// Whether a `guaita_pass` value is valid for this visitor and address right now.
pub fn pass_ok(signer: &Signer, visitor: &str, ip: &str, value: &str) -> bool {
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
    signer.mac_ok(&pass_payload(visitor, ip, expires), signature)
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
    fn the_pass_follows_the_visitor_and_the_address_and_expires() {
        let signer = Signer::ephemeral();
        let cookie = pass_cookie(&signer, "", "203.0.113.9", false);
        let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        assert!(pass_ok(&signer, "", "203.0.113.9", value));
        assert!(!pass_ok(&signer, "", "203.0.113.10", value));
        // A pass issued to a visitor does not serve another browser or another address.
        let named = pass_cookie(&signer, "abc", "203.0.113.9", false);
        let named_value = named.split(';').next().unwrap().split_once('=').unwrap().1;
        assert!(pass_ok(&signer, "abc", "203.0.113.9", named_value));
        assert!(!pass_ok(&signer, "other", "203.0.113.9", named_value));
        assert!(!pass_ok(&signer, "", "203.0.113.9", named_value));
        assert!(!pass_ok(&signer, "abc", "203.0.113.10", named_value));
        assert!(!pass_ok(&signer, "", "203.0.113.9", "p1.1.0"));
        assert!(!pass_ok(&signer, "", "203.0.113.9", "nonsense"));
        assert!(cookie.contains("HttpOnly"));
        assert!(!cookie.contains("Secure"));
        assert!(pass_cookie(&signer, "", "203.0.113.9", true).contains("; Secure"));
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
    fn a_visitor_challenge_does_not_touch_its_neighbours() {
        let store = Store::default();
        let visitor = "0123456789abcdef0123456789abcdef";
        store.mark_visitor(visitor, "203.0.113.9", 600, "r1", "Rule");
        assert!(store.visitor_challenged(visitor).is_some());
        assert_eq!(store.visitors(), vec![visitor.to_string()]);
        assert!(store.ips().is_empty(), "the address is not challenged");
        assert!(store.entry_for("203.0.113.9", visitor).is_some());
        // A neighbour behind the same address with another cookie is not.
        assert!(
            store
                .entry_for("203.0.113.9", "ffffffffffffffffffffffffffffffff")
                .is_none()
        );
        // The panel lifts it by the visitor id.
        assert!(store.lift(visitor));
        assert!(store.visitor_challenged(visitor).is_none());
        // No cookie at all falls back to the address.
        store.mark_visitor("  ", "203.0.113.9", 600, "r1", "Rule");
        assert!(store.is_challenged("203.0.113.9").is_some());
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
