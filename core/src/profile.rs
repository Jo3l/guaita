// SPDX-License-Identifier: GPL-3.0-only
//! Visitor identity, so a ban can name a person behind a shared address instead of the address.
//!
//! One home NAT or a mobile carrier's CGNAT can put hundreds of people behind the same IP. A ban
//! that names the address cuts all of them; a ban that names the cookie cuts the one visitor.
//!
//! The value is `v1.<32 hex>.<16 hex signature>`; the signature is HMAC-SHA256 over `v1.<id>`
//! with a per-install key kept in `<data>/profile.key` (0600, generated on first boot). Without
//! the key a client could mint any id it wanted, and a subject could be framed by guessing an id
//! it does not hold.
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

const VERSION: &str = "v1";
/// Bytes of the HMAC kept in the cookie: 64 bits is far more than enough to reject a forgery
/// (the id itself is already 128 random bits, and it is what is banned).
const SIGNATURE_BYTES: usize = 8;
const ID_BYTES: usize = 16;
/// A year. The value is what a profile ban names, so it has to outlive a ban.
const MAX_AGE_S: u64 = 365 * 24 * 3600;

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

    fn signature(&self, id: &str) -> String {
        self.mac(&format!("{VERSION}.{id}"))
    }

    /// HMAC of an arbitrary payload, truncated. The challenge tokens and the pass cookie are
    /// signed the same way: one key, one primitive, one place to rotate.
    pub fn mac(&self, payload: &str) -> String {
        let tag = hmac::sign(&self.key, payload.as_bytes());
        hex(&tag.as_ref()[..SIGNATURE_BYTES])
    }

    /// Constant-time check of a payload against a signature this installation wrote.
    pub fn mac_ok(&self, payload: &str, signature: &str) -> bool {
        self.mac(payload)
            .as_bytes()
            .ct_eq(signature.as_bytes())
            .unwrap_u8()
            == 1
    }

    /// The id inside a presented cookie value, when this installation signed it.
    pub fn verify(&self, value: &str) -> Option<String> {
        let rest = value.strip_prefix(VERSION)?.strip_prefix('.')?;
        let (id, signature) = rest.rsplit_once('.')?;
        if id.len() != ID_BYTES * 2 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let expected = self.signature(id);
        // Constant time: a comparison that returns early leaks the signature byte by byte.
        if expected.as_bytes().ct_eq(signature.as_bytes()).unwrap_u8() == 1 {
            // Stored ids are lowercase: an uppercase cookie must match its lowercase id.
            Some(id.to_ascii_lowercase())
        } else {
            None
        }
    }

    /// `Set-Cookie` value for an id. `Secure` only over TLS: a host may be plain HTTP behind the
    /// tunnel, and a `Secure` cookie there never comes back.
    pub fn set_cookie(&self, id: &str, secure: bool) -> String {
        let signature = self.signature(id);
        let secure = if secure { "; Secure" } else { "" };
        format!(
            "{COOKIE}={VERSION}.{id}.{signature}; Path=/; HttpOnly; SameSite=Lax; \
             Max-Age={MAX_AGE_S}{secure}"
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

    #[test]
    fn round_trip() {
        let signer = Signer::ephemeral();
        let id = new_id();
        assert_eq!(id.len(), 32);
        assert_eq!(
            signer.verify(&format!("v1.{id}.{}", signer.signature(&id))),
            Some(id)
        );
    }

    #[test]
    fn rejects_a_forged_id() {
        let signer = Signer::ephemeral();
        let other = Signer::ephemeral();
        let id = new_id();
        assert!(
            signer
                .verify(&format!("v1.{id}.{}", other.signature(&id)))
                .is_none()
        );
        assert!(signer.verify("v1.deadbeef.deadbeef").is_none());
        assert!(signer.verify("").is_none());
        assert!(signer.verify(&id).is_none());
        assert!(
            signer
                .verify(&format!("{id}.{}", signer.signature(&id)))
                .is_none()
        );
    }

    #[test]
    fn rejects_a_mangled_signature() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let value = format!("v1.{id}.{}", signer.signature(&id));
        let last = if value.ends_with('0') { '1' } else { '0' };
        let tampered = format!("{}{last}", &value[..value.len() - 1]);
        assert_ne!(tampered, value);
        assert!(signer.verify(&tampered).is_none());
    }

    #[test]
    fn cookie_carries_the_attributes() {
        let signer = Signer::ephemeral();
        let id = new_id();
        let plain = signer.set_cookie(&id, false);
        assert!(plain.contains("HttpOnly"));
        assert!(plain.contains("SameSite=Lax"));
        assert!(plain.contains("Path=/"));
        assert!(!plain.contains("Secure"));
        assert!(signer.set_cookie(&id, true).contains("; Secure"));
        // The cookie it writes is one it accepts.
        let value = plain
            .split(';')
            .next()
            .and_then(|pair| pair.split_once('='))
            .map(|(_, value)| value)
            .unwrap();
        assert_eq!(signer.verify(value), Some(id));
    }

    #[test]
    fn key_file_is_private_and_stable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profile.key");
        let first = Signer::load_or_create(&path).unwrap();
        let id = new_id();
        let cookie = first.set_cookie(&id, false);
        // A second load reads the same key, so the cookie still verifies after a restart.
        let second = Signer::load_or_create(&path).unwrap();
        let value = cookie.split(';').next().unwrap().split_once('=').unwrap().1;
        assert_eq!(second.verify(value), Some(id));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
