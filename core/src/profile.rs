// SPDX-License-Identifier: GPL-3.0-only
//! Visitor identity, so the rules can tell one person from the neighbours sharing an address.
//!
//! One home NAT or a mobile carrier's CGNAT can put hundreds of people behind the same IP. The
//! visitor cookie names the browser, and everything that has to avoid blaming the address
//! (per-visitor limits, the challenge ladder's counters) reads this id.
//!
//! The value is `v2.<32 hex id>.<16 hex id tag>.<16 hex binding tag>`. The id tag is HMAC-SHA256
//! over `vid.id.<id>` with a per-install key kept in `<data>/profile.key` (0600, generated on
//! first boot): without the key a client could mint any id it wanted. The binding tag is HMAC
//! over `vid.bind.<id>.<address and User-Agent>`: the client a cookie was issued to is part of
//! the signature, so a copied cookie does not verify on another machine or from another address
//! (it says so instead of naming the visitor), and nobody can get a stranger's id counted or
//! challenged by presenting it from elsewhere. Neither the address nor the User-Agent travel in
//! the cookie.
//!
//! The cookie is first-party and `HttpOnly`: it identifies a browser to the host that issued it
//! and to nothing else. It is not a tracking cookie across sites, and it is not shared between
//! hosts (a cookie does not cross registrable domains the panel does not know).

use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use std::path::Path;
use subtle::ConstantTimeEq;

/// Cookie that carries the visitor id.
pub const COOKIE: &str = "guaita_vid";

const VERSION: &str = "v2";
/// Bytes of each HMAC tag kept in the cookie: 64 bits is far more than enough to reject a forgery
/// (the id itself is already 128 random bits, and it is what gets counted).
const TAG_BYTES: usize = 8;
const ID_BYTES: usize = 16;
/// A year. The id is what the visitor is known by, so it has to outlive a strike.
const MAX_AGE_S: u64 = 365 * 24 * 3600;

/// The client a cookie is bound to: its address and its User-Agent, canonicalized into one string.
/// It never travels inside the cookie; it is HMAC input, recomputed from each request.
pub fn binding(ip: &str, user_agent: &str) -> String {
    format!("{}\n{}", ip.trim(), user_agent)
}

/// What checking a presented cookie says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// Signed for this id and for this client.
    Valid(String),
    /// This installation issued the id, but to another client (another address or User-Agent):
    /// the value was copied. It names nobody.
    Copied(String),
    /// Not ours, malformed or tampered with.
    Invalid,
}

/// Signs visitor ids and builds the cookie that carries them.
pub struct Signer {
    key: hmac::Key,
}

impl Signer {
    /// Reads the key from `path`, or creates it with 0600 permissions.
    pub fn load_or_create(path: &Path) -> std::io::Result<Self> {
        if let Ok(bytes) = std::fs::read(path)
            && bytes.len() == 32
        {
            return Ok(Self::from_key(&bytes));
        }
        let mut key = [0u8; 32];
        SystemRandom::new()
            .fill(&mut key)
            .map_err(|_| std::io::Error::other("the system has no entropy for the profile key"))?;
        write_private(path, &key)?;
        Ok(Self::from_key(&key))
    }

    /// A key that lives only in memory: cookies issued now will not verify after a restart. Used
    /// only when the data directory cannot be written, and the caller warns about it.
    pub fn ephemeral() -> Self {
        let mut key = [0u8; 32];
        let _ = SystemRandom::new().fill(&mut key);
        Self::from_key(&key)
    }

    fn from_key(bytes: &[u8]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, bytes),
        }
    }

    fn id_tag(&self, id: &str) -> String {
        self.mac(&format!("vid.id.{id}"))
    }

    fn bind_tag(&self, id: &str, binding: &str) -> String {
        self.mac(&format!("vid.bind.{id}.{binding}"))
    }

    /// HMAC of an arbitrary payload, truncated. The challenge tokens and the pass cookie are
    /// signed the same way: one key, one primitive, one place to rotate.
    pub fn mac(&self, payload: &str) -> String {
        let tag = hmac::sign(&self.key, payload.as_bytes());
        hex(&tag.as_ref()[..TAG_BYTES])
    }

    /// Constant-time check of a payload against a signature this installation wrote.
    pub fn mac_ok(&self, payload: &str, signature: &str) -> bool {
        self.mac(payload)
            .as_bytes()
            .ct_eq(signature.as_bytes())
            .unwrap_u8()
            == 1
    }

    /// The id inside a presented cookie value, when this installation issued it to this very
    /// client. A copied cookie names nobody.
    pub fn verify(&self, value: &str, binding: &str) -> Option<String> {
        match self.check(value, binding) {
            Check::Valid(id) => Some(id),
            _ => None,
        }
    }

    /// Checks a presented cookie against the client presenting it.
    pub fn check(&self, value: &str, binding: &str) -> Check {
        let Some(rest) = value
            .strip_prefix(VERSION)
            .and_then(|rest| rest.strip_prefix('.'))
        else {
            return Check::Invalid;
        };
        let mut parts = rest.split('.');
        let (Some(id), Some(id_tag), Some(bind_tag), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Check::Invalid;
        };
        if id.len() != ID_BYTES * 2 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Check::Invalid;
        }
        // Stored ids are lowercase: an uppercase cookie must match its lowercase id.
        let id = id.to_ascii_lowercase();
        // Constant time: a comparison that returns early leaks the tag byte by byte.
        if self
            .id_tag(&id)
            .as_bytes()
            .ct_eq(id_tag.as_bytes())
            .unwrap_u8()
            != 1
        {
            return Check::Invalid;
        }
        if self
            .bind_tag(&id, binding)
            .as_bytes()
            .ct_eq(bind_tag.as_bytes())
            .unwrap_u8()
            == 1
        {
            Check::Valid(id)
        } else {
            Check::Copied(id)
        }
    }

    /// `Set-Cookie` value for an id issued to `binding`. `Secure` only over TLS: a host may be
    /// plain HTTP behind the tunnel, and a `Secure` cookie there never comes back.
    pub fn set_cookie(&self, id: &str, binding: &str, secure: bool) -> String {
        let secure = if secure { "; Secure" } else { "" };
        format!(
            "{COOKIE}={VERSION}.{id}.{}.{}; Path=/; HttpOnly; SameSite=Lax; \
             Max-Age={MAX_AGE_S}{secure}",
            self.id_tag(id),
            self.bind_tag(id, binding)
        )
    }
}

/// A fresh 128-bit id, in hex.
pub fn new_id() -> String {
    let mut bytes = [0u8; ID_BYTES];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        // There is no safe fallback for identity: without entropy, no id.
        return String::new();
    }
    hex(&bytes)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Writes a file only the owner can read. The key is a credential: with it, cookies can be forged.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value_of(cookie: &str) -> String {
        cookie
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value.to_string())
            .unwrap()
    }

    #[test]
    fn round_trip() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let binding = binding("203.0.113.9", "curl/8");
        assert_eq!(id.len(), 32);
        let value = value_of(&signer.set_cookie(&id, &binding, false));
        assert_eq!(signer.verify(&value, &binding), Some(id.clone()));
        assert_eq!(signer.check(&value, &binding), Check::Valid(id));
    }

    #[test]
    fn rejects_a_forged_id() {
        let signer = Signer::ephemeral();
        let other = Signer::ephemeral();
        let id = new_id();
        let binding = binding("203.0.113.9", "curl/8");
        let value = value_of(&other.set_cookie(&id, &binding, false));
        assert_eq!(signer.verify(&value, &binding), None);
        assert_eq!(signer.check(&value, &binding), Check::Invalid);
        assert_eq!(
            signer.check("v2.deadbeef.deadbeef", &binding),
            Check::Invalid
        );
        assert_eq!(signer.check("", &binding), Check::Invalid);
        assert_eq!(signer.check(&id, &binding), Check::Invalid);
        assert_eq!(
            signer.check(&format!("{id}.{}", signer.id_tag(&id)), &binding),
            Check::Invalid
        );
    }

    #[test]
    fn rejects_a_mangled_tag() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let binding = binding("203.0.113.9", "curl/8");
        let value = value_of(&signer.set_cookie(&id, &binding, false));
        // A mangled binding tag is a value issued to another client (or damaged in flight); the
        // id tag is what proves this installation wrote the id at all.
        let last = if value.ends_with('0') { '1' } else { '0' };
        let tampered = format!("{}{last}", &value[..value.len() - 1]);
        assert_ne!(tampered, value);
        assert_eq!(signer.check(&tampered, &binding), Check::Copied(id.clone()));
        // Flip the id tag instead: not ours, nothing is named.
        let mut parts: Vec<String> = value.split('.').map(str::to_string).collect();
        let idx = parts[2].len() - 1;
        let flipped = if parts[2].ends_with('0') { '1' } else { '0' };
        parts[2].replace_range(idx.., &flipped.to_string());
        let bad_id_tag = parts.join(".");
        assert_ne!(bad_id_tag, value);
        assert_eq!(signer.check(&bad_id_tag, &binding), Check::Invalid);
    }

    #[test]
    fn a_copied_cookie_says_it_was_issued_elsewhere() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let home = binding("203.0.113.9", "Mozilla/5.0 (X11; Linux x86_64)");
        let value = value_of(&signer.set_cookie(&id, &home, false));
        // Another address with the same browser: the id is ours, the client is not.
        let elsewhere = binding("198.51.100.7", "Mozilla/5.0 (X11; Linux x86_64)");
        assert_eq!(signer.check(&value, &elsewhere), Check::Copied(id.clone()));
        assert_eq!(signer.verify(&value, &elsewhere), None);
        // Same address, another browser.
        let other_browser = binding("203.0.113.9", "curl/8");
        assert_eq!(
            signer.check(&value, &other_browser),
            Check::Copied(id.clone())
        );
        // The binding tag cannot be re-signed for another client without the key.
        let other = Signer::ephemeral();
        let forged = format!(
            "v2.{id}.{}.{}",
            other.id_tag(&id),
            other.bind_tag(&id, &elsewhere)
        );
        assert_eq!(signer.check(&forged, &elsewhere), Check::Invalid);
    }

    #[test]
    fn cookie_carries_the_attributes() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let binding = binding("203.0.113.9", "curl/8");
        let plain = signer.set_cookie(&id, &binding, false);
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Lax"));
        assert!(plain.contains("Path=/"));
        assert!(!plain.contains("Secure"));
        assert!(signer.set_cookie(&id, &binding, true).contains("; Secure"));
        // The cookie it writes is one it accepts.
        assert_eq!(signer.verify(&value_of(&plain), &binding), Some(id));
        // Neither the address nor the User-Agent travel in the cookie.
        assert!(!plain.contains("203.0.113.9"), "{plain}");
        assert!(!plain.contains("curl"), "{plain}");
    }

    #[test]
    fn key_file_is_private_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.key");
        let first = Signer::load_or_create(&path).unwrap();
        let id = new_id();
        let binding = binding("203.0.113.9", "curl/8");
        let cookie = first.set_cookie(&id, &binding, false);
        // A second load reads the same key, so the cookie still verifies after a restart.
        let second = Signer::load_or_create(&path).unwrap();
        assert_eq!(second.verify(&value_of(&cookie), &binding), Some(id));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
