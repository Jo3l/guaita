// SPDX-License-Identifier: GPL-3.0-only
//! Listas de acceso: usuarios con contraseña (basic auth de nginx) y listas que agrupan usuarios
//! con reglas de IP.
//!
//! nginx no entiende argon2, y la contraseña del panel no se reutiliza: aquí se guarda el hash
//! `$apr1$` (el MD5 de Apache), que es el que `auth_basic` valida sin módulos extra. El fichero
//! `htpasswd` de cada host se regenera en cada apply, antes de `nginx -t`.
//!
//! Un host puede vincular listas enteras y usuarios sueltos: el resultado es la unión.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::hosts::Host;

/// Topes: una lista con cientos de usuarios es señal de que algo se está haciendo mal.
pub const MAX_USERS: usize = 200;
pub const MAX_LISTS: usize = 100;
/// Contraseña mínima de un usuario de acceso (no es la del panel).
const MIN_PASSWORD: usize = 4;
const MAX_NAME: usize = 64;
/// Caracteres que rompen el fichero `htpasswd` (separador y saltos de línea).
const BAD_NAME: [char; 3] = [':', '\n', '\r'];

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Usuario de acceso. La contraseña no se guarda: solo el hash `$apr1$`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessUser {
    #[serde(default)]
    pub id: String,
    /// Nombre de usuario que se teclea en el diálogo del navegador.
    pub name: String,
    /// `$apr1$<salt>$<hash>`.
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub created_at_ms: u64,
}

/// Lista de acceso: un grupo de usuarios y, opcionalmente, reglas de IP.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct AccessList {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// Ids de usuario.
    #[serde(default)]
    pub users: Vec<String>,
    /// IPs o redes que pasan sin contraseña (`10.0.0.0/8`, `192.168.1.20`).
    #[serde(default)]
    pub allow: Vec<String>,
    /// IPs o redes que se rechazan siempre.
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AccessFile {
    #[serde(default)]
    users: Vec<AccessUser>,
    #[serde(default)]
    lists: Vec<AccessList>,
}

/// Lo que nginx necesita de un host: usuarios para `auth_basic` y reglas de IP.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostAccess {
    pub users: Vec<AccessUser>,
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl HostAccess {
    pub fn needs_auth(&self) -> bool {
        !self.users.is_empty()
    }

    pub fn has_ip_rules(&self) -> bool {
        !self.allow.is_empty() || !self.deny.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        !self.needs_auth() && !self.has_ip_rules()
    }
}

pub struct AccessStore {
    path: PathBuf,
    data: Mutex<AccessFile>,
}

impl AccessStore {
    pub fn load(path: &Path) -> Self {
        let data = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AccessFile>(&raw).ok())
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            data: Mutex::new(data),
        }
    }

    pub fn users(&self) -> Vec<AccessUser> {
        let mut users = self.data.lock().unwrap().users.clone();
        users.sort_by(|a, b| a.name.cmp(&b.name));
        users
    }

    pub fn lists(&self) -> Vec<AccessList> {
        let mut lists = self.data.lock().unwrap().lists.clone();
        lists.sort_by(|a, b| a.name.cmp(&b.name));
        lists
    }

    /// Un usuario con la contraseña ya cifrada. `password` vacío al editar conserva la actual.
    pub fn upsert_user(
        &self,
        user: AccessUser,
        password: Option<&str>,
    ) -> Result<AccessUser, String> {
        let name = user.name.trim().to_string();
        if name.is_empty() {
            return Err("el usuario necesita un nombre".into());
        }
        if name.chars().count() > MAX_NAME || name.chars().any(|c| BAD_NAME.contains(&c)) {
            return Err(format!(
                "el nombre no puede pasar de {MAX_NAME} caracteres ni llevar «:»"
            ));
        }
        let mut data = self.data.lock().unwrap();
        let mut out = AccessUser {
            id: user.id.clone(),
            name: name.clone(),
            hash: user.hash.clone(),
            created_at_ms: user.created_at_ms,
        };
        let existing = if out.id.trim().is_empty() {
            None
        } else {
            data.users.iter().position(|u| u.id == out.id)
        };
        if let Some(index) = existing {
            // Renombrar a un nombre ya usado por otro id no vale.
            if data
                .users
                .iter()
                .enumerate()
                .any(|(i, u)| i != index && u.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("ya hay un usuario llamado {name}"));
            }
            out.created_at_ms = data.users[index].created_at_ms;
            if let Some(password) = password {
                out.hash = hash_password(password)?;
            } else if out.hash.is_empty() {
                out.hash = data.users[index].hash.clone();
            }
            data.users[index] = out.clone();
        } else {
            if data.users.len() >= MAX_USERS {
                return Err(format!("máximo de {MAX_USERS} usuarios"));
            }
            if data
                .users
                .iter()
                .any(|u| u.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("ya hay un usuario llamado {name}"));
            }
            let password = password.ok_or("el usuario necesita una contraseña")?;
            out.hash = hash_password(password)?;
            out.id = unique_id(&data, &out.id, &name);
            out.created_at_ms = now_ms();
            data.users.push(out.clone());
        }
        Self::save(&self.path, &data)?;
        Ok(out)
    }

    /// Borra el usuario y lo quita de todas las listas.
    pub fn delete_user(&self, id: &str) -> Result<bool, String> {
        let mut data = self.data.lock().unwrap();
        let before = data.users.len();
        data.users.retain(|user| user.id != id);
        if data.users.len() == before {
            return Ok(false);
        }
        for list in &mut data.lists {
            list.users.retain(|user| user != id);
        }
        Self::save(&self.path, &data)?;
        Ok(true)
    }

    pub fn upsert_list(&self, list: AccessList) -> Result<AccessList, String> {
        let name = list.name.trim().to_string();
        if name.is_empty() {
            return Err("la lista necesita un nombre".into());
        }
        if name.chars().count() > MAX_NAME {
            return Err(format!("el nombre no puede pasar de {MAX_NAME} caracteres"));
        }
        let allow = clean_nets(&list.allow)?;
        let deny = clean_nets(&list.deny)?;
        let mut data = self.data.lock().unwrap();
        let known: Vec<String> = data.users.iter().map(|user| user.id.clone()).collect();
        let mut users: Vec<String> = Vec::new();
        for id in &list.users {
            if !known.contains(id) {
                return Err(format!("el usuario {id} no existe"));
            }
            if !users.contains(id) {
                users.push(id.clone());
            }
        }
        let mut out = AccessList {
            id: list.id.clone(),
            name: name.clone(),
            users,
            allow,
            deny,
        };
        let existing = if out.id.trim().is_empty() {
            None
        } else {
            data.lists.iter().position(|item| item.id == out.id)
        };
        if let Some(index) = existing {
            if data
                .lists
                .iter()
                .enumerate()
                .any(|(i, item)| i != index && item.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("ya hay una lista llamada {name}"));
            }
            data.lists[index] = out.clone();
        } else {
            if data.lists.len() >= MAX_LISTS {
                return Err(format!("máximo de {MAX_LISTS} listas"));
            }
            if data
                .lists
                .iter()
                .any(|item| item.name.eq_ignore_ascii_case(&name))
            {
                return Err(format!("ya hay una lista llamada {name}"));
            }
            out.id = unique_id(&data, &out.id, &name);
            data.lists.push(out.clone());
        }
        Self::save(&self.path, &data)?;
        Ok(out)
    }

    pub fn delete_list(&self, id: &str) -> Result<bool, String> {
        let mut data = self.data.lock().unwrap();
        let before = data.lists.len();
        data.lists.retain(|list| list.id != id);
        if data.lists.len() == before {
            return Ok(false);
        }
        Self::save(&self.path, &data)?;
        Ok(true)
    }

    /// Usuarios y reglas de IP que le tocan a un host (unión de sus listas y sus usuarios sueltos).
    pub fn resolve(&self, host: &Host) -> HostAccess {
        let data = self.data.lock().unwrap();
        let mut users: Vec<AccessUser> = Vec::new();
        let mut allow: Vec<String> = Vec::new();
        let mut deny: Vec<String> = Vec::new();

        let push_user = |user: &AccessUser, users: &mut Vec<AccessUser>| {
            if !users.iter().any(|item| item.id == user.id) {
                users.push(user.clone());
            }
        };

        for id in &host.access_users {
            if let Some(user) = data.users.iter().find(|user| &user.id == id) {
                push_user(user, &mut users);
            }
        }
        for list_id in &host.access_lists {
            let Some(list) = data.lists.iter().find(|list| &list.id == list_id) else {
                continue;
            };
            for id in &list.users {
                if let Some(user) = data.users.iter().find(|user| &user.id == id) {
                    push_user(user, &mut users);
                }
            }
            for net in &list.allow {
                if !allow.contains(net) {
                    allow.push(net.clone());
                }
            }
            for net in &list.deny {
                if !deny.contains(net) {
                    deny.push(net.clone());
                }
            }
        }
        // Una IP permitida y denegada a la vez: gana el deny, que es la lectura prudente.
        allow.retain(|net| !deny.contains(net));
        // Orden estable: el htpasswd sale idéntico entre applies.
        users.sort_by(|a, b| a.name.cmp(&b.name));
        HostAccess { users, allow, deny }
    }

    /// Escribe `<dir>/<host_id>.htpasswd` para cada host con usuarios y borra los huérfanos.
    pub fn sync(&self, hosts: &[Host], dir: &Path) -> Result<(), String> {
        std::fs::create_dir_all(dir).map_err(|err| format!("acceso: {err}"))?;
        let mut keep: BTreeSet<String> = BTreeSet::new();
        for host in hosts {
            let access = self.resolve(host);
            if !access.needs_auth() {
                continue;
            }
            if !safe_id(&host.id) {
                continue;
            }
            let file = format!("{}.htpasswd", host.id);
            let body: String = access
                .users
                .iter()
                .map(|user| format!("{}:{}\n", user.name, user.hash))
                .collect();
            let path = dir.join(&file);
            std::fs::write(&path, body).map_err(|err| format!("acceso: {err}"))?;
            // nginx lee el fichero como www-data en cada petición.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).ok();
            }
            keep.insert(file);
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.ends_with(".htpasswd") && !keep.contains(&name) {
                    std::fs::remove_file(entry.path()).ok();
                }
            }
        }
        Ok(())
    }

    fn save(path: &Path, data: &AccessFile) -> Result<(), String> {
        let raw = serde_json::to_string_pretty(data).map_err(|err| err.to_string())?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| err.to_string())?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, format!("{raw}\n")).map_err(|err| err.to_string())?;
        std::fs::rename(&tmp, path).map_err(|err| err.to_string())
    }
}

/// Id estable a partir del nombre, sin chocar con los existentes.
fn unique_id(data: &AccessFile, given: &str, name: &str) -> String {
    let exists = |candidate: &str| -> bool {
        data.users.iter().any(|user| user.id == candidate)
            || data.lists.iter().any(|list| list.id == candidate)
    };
    let base = slug(given, name);
    if !exists(&base) {
        return base;
    }
    for n in 2.. {
        let candidate = format!("{base}-{n}");
        if !exists(&candidate) {
            return candidate;
        }
    }
    unreachable!()
}

fn slug(given: &str, name: &str) -> String {
    let raw = if given.trim().is_empty() { name } else { given };
    let base: String = raw
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let base = base.trim_matches('-').to_string();
    if base.is_empty() {
        "acceso".to_string()
    } else {
        base.chars().take(48).collect()
    }
}

pub fn safe_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Normaliza y valida una lista de IPs/redes.
fn clean_nets(raw: &[String]) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for entry in raw {
        let text = entry.trim();
        if text.is_empty() {
            continue;
        }
        if !valid_net(text) {
            return Err(format!("«{text}» no es una IP ni una red válida"));
        }
        if !out.contains(&text.to_string()) {
            out.push(text.to_string());
        }
    }
    Ok(out)
}

/// `1.2.3.4`, `10.0.0.0/8`, `::1` o `2001:db8::/32`.
fn valid_net(text: &str) -> bool {
    let (addr, prefix) = match text.split_once('/') {
        Some((addr, prefix)) => (addr, Some(prefix)),
        None => (text, None),
    };
    let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => {
            let Ok(bits) = prefix.parse::<u8>() else {
                return false;
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            bits <= max
        }
    }
}

/// Hash `$apr1$` de Apache, que nginx valida con `auth_basic`.
pub fn hash_password(password: &str) -> Result<String, String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(format!(
            "la contraseña necesita al menos {MIN_PASSWORD} caracteres"
        ));
    }
    if password.chars().any(|c| c.is_control()) {
        return Err("la contraseña no puede llevar caracteres de control".into());
    }
    let salt = random_salt();
    Ok(apr1(password, &salt))
}

/// ¿La contraseña corresponde al hash guardado?
pub fn verify_password(password: &str, hash: &str) -> bool {
    let Some(rest) = hash.strip_prefix("$apr1$") else {
        return false;
    };
    let Some((salt, _)) = rest.split_once('$') else {
        return false;
    };
    // Comparación de tiempo constante: el hash no es secreto, pero no cuesta nada.
    let candidate = apr1(password, salt);
    let a = candidate.as_bytes();
    let b = hash.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random_salt() -> String {
    use std::fmt::Write as _;
    let mut bytes = [0u8; 6];
    if getrandom::fill(&mut bytes).is_err() {
        // Sin entropía no se emite un hash débil: se usa el reloj, que al menos varía.
        let now = now_ms().to_le_bytes();
        bytes[..6].copy_from_slice(&now[..6]);
    }
    const CHARSET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut salt = String::with_capacity(8);
    for byte in bytes {
        let _ = write!(
            salt,
            "{}",
            CHARSET[(byte % CHARSET.len() as u8) as usize] as char
        );
    }
    salt
}

// ---------------------------------------------------------------------------------------------
// MD5 + apr1 (Apache). nginx no entiende argon2; esto es lo que lee `auth_basic_user_file`.
// ---------------------------------------------------------------------------------------------

const MD5_SHIFT: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9,
    14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15,
    21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const MD5_K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

fn md5(input: &[u8]) -> [u8; 16] {
    let mut data = input.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    let mut state: [u32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    for chunk in data.chunks(64) {
        let mut words = [0u32; 16];
        for (i, word) in words.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(MD5_K[i])
                .wrapping_add(words[g]);
            b = b.wrapping_add(sum.rotate_left(MD5_SHIFT[i]));
            a = tmp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

const ITOA64: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(mut value: u32, count: usize) -> String {
    let mut out = String::with_capacity(count);
    for _ in 0..count {
        out.push(ITOA64[(value & 0x3f) as usize] as char);
        value >>= 6;
    }
    out
}

fn b64(a: u8, b: u8, c: u8, count: usize) -> String {
    let value = ((a as u32) << 16) | ((b as u32) << 8) | c as u32;
    to64(value, count)
}

/// `apr1` de Apache con un salt dado (hasta 8 caracteres).
pub fn apr1(password: &str, salt: &str) -> String {
    let password = password.as_bytes();
    let salt: String = salt.chars().take(8).collect();

    // El contexto del primer resumen sigue vivo: sobre él se siguen añadiendo trozos.
    let mut ctx = Vec::new();
    ctx.extend_from_slice(password);
    ctx.extend_from_slice(b"$apr1$");
    ctx.extend_from_slice(salt.as_bytes());
    let mut digest = md5(&ctx);

    // Suma alternativa: MD5(password + salt + password).
    let mut alt = Vec::new();
    alt.extend_from_slice(password);
    alt.extend_from_slice(salt.as_bytes());
    alt.extend_from_slice(password);
    let alt_sum = md5(&alt);

    let mut left = password.len();
    while left > 0 {
        let take = left.min(16);
        ctx.extend_from_slice(&alt_sum[..take]);
        left -= take;
    }
    // Un byte por cada bit de la longitud: 0 si el bit está puesto, el primer carácter si no.
    let mut bits = password.len();
    while bits > 0 {
        if bits & 1 == 1 {
            ctx.push(0);
        } else {
            ctx.extend_from_slice(&password[..1]);
        }
        bits >>= 1;
    }
    digest.copy_from_slice(&md5(&ctx));

    for i in 0..1000 {
        let mut round = Vec::new();
        if i & 1 == 1 {
            round.extend_from_slice(password);
        } else {
            round.extend_from_slice(&digest);
        }
        if i % 3 != 0 {
            round.extend_from_slice(salt.as_bytes());
        }
        if i % 7 != 0 {
            round.extend_from_slice(password);
        }
        if i & 1 == 1 {
            round.extend_from_slice(&digest);
        } else {
            round.extend_from_slice(password);
        }
        digest.copy_from_slice(&md5(&round));
    }

    let d = digest;
    let mut out = String::with_capacity(24);
    out.push_str(&b64(d[0], d[6], d[12], 4));
    out.push_str(&b64(d[1], d[7], d[13], 4));
    out.push_str(&b64(d[2], d[8], d[14], 4));
    out.push_str(&b64(d[3], d[9], d[15], 4));
    out.push_str(&b64(d[4], d[10], d[5], 4));
    out.push_str(&b64(0, 0, d[11], 2));
    format!("$apr1${salt}${out}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(id: &str) -> Host {
        Host {
            id: id.into(),
            hostname: format!("{id}.ejemplo.com"),
            ..Host::default()
        }
    }

    #[test]
    fn apr1_coincide_con_openssl() {
        // Vectores sacados de `openssl passwd -apr1 -salt <salt> <clave>`.
        assert_eq!(
            apr1("password", "salttest"),
            "$apr1$salttest$Z3kPvrOm2Ll.ihlOFP4c0."
        );
        assert_eq!(apr1("secret", "S4lt"), "$apr1$S4lt$sp7YIWTfkj6VFuypHjrwm/");
        assert_eq!(apr1("", "abc"), "$apr1$abc$BfqKdn9xFDWJPa3kcp/PH0");
        assert_eq!(apr1(" ", "abc"), "$apr1$abc$2UKH8ifjFUDsKB6YD.LqP0");
    }

    #[test]
    fn el_hash_se_verifica_y_rechaza_otra_clave() {
        let hash = hash_password("contraseña-larga").expect("hash");
        assert!(hash.starts_with("$apr1$"));
        assert!(verify_password("contraseña-larga", &hash));
        assert!(!verify_password("otra-cosa", &hash));
        assert!(!verify_password("contraseña-larga", "$2b$12$nada"));
    }

    #[test]
    fn la_clave_corta_se_rechaza() {
        assert!(hash_password("abc").is_err());
        assert!(hash_password("").is_err());
    }

    #[test]
    fn usuarios_y_listas_se_guardan_con_ids_estables() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccessStore::load(&dir.path().join("access.json"));
        let user = store
            .upsert_user(
                AccessUser {
                    id: String::new(),
                    name: "Ana".into(),
                    hash: String::new(),
                    created_at_ms: 0,
                },
                Some("clave-larga"),
            )
            .expect("usuario");
        assert_eq!(user.id, "ana");
        // La segunda vez, con el mismo nombre, choca.
        let dup = store.upsert_user(
            AccessUser {
                id: String::new(),
                name: "ana".into(),
                hash: String::new(),
                created_at_ms: 0,
            },
            Some("otra-larga"),
        );
        assert!(dup.is_err());

        let list = store
            .upsert_list(AccessList {
                id: String::new(),
                name: "Internos".into(),
                users: vec![user.id.clone()],
                allow: vec!["10.0.0.0/8".into(), "192.168.1.20".into()],
                deny: vec!["10.9.9.9".into()],
            })
            .expect("lista");
        assert_eq!(list.id, "internos");

        // Recargado de disco: misma verdad.
        let reloaded = AccessStore::load(&dir.path().join("access.json"));
        assert_eq!(reloaded.users().len(), 1);
        assert_eq!(reloaded.lists().len(), 1);
    }

    #[test]
    fn las_redes_mal_escritas_se_rechazan() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccessStore::load(&dir.path().join("access.json"));
        let bad = store.upsert_list(AccessList {
            id: String::new(),
            name: "Mala".into(),
            users: vec![],
            allow: vec!["10.0.0.0/99".into()],
            deny: vec![],
        });
        assert!(bad.is_err());
        assert!(valid_net("::1"));
        assert!(valid_net("2001:db8::/32"));
        assert!(!valid_net("nodo.local"));
        assert!(!valid_net("10.0.0.0/"));
    }

    #[test]
    fn el_host_hereda_listas_y_usuarios_sueltos() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccessStore::load(&dir.path().join("access.json"));
        let ana = store
            .upsert_user(
                AccessUser {
                    id: String::new(),
                    name: "ana".into(),
                    hash: String::new(),
                    created_at_ms: 0,
                },
                Some("clave-ana"),
            )
            .unwrap();
        let luis = store
            .upsert_user(
                AccessUser {
                    id: String::new(),
                    name: "luis".into(),
                    hash: String::new(),
                    created_at_ms: 0,
                },
                Some("clave-luis"),
            )
            .unwrap();
        let list = store
            .upsert_list(AccessList {
                id: String::new(),
                name: "equipo".into(),
                users: vec![ana.id.clone()],
                allow: vec!["10.0.0.0/8".into()],
                deny: vec!["10.0.0.0/8".into()],
            })
            .unwrap();

        let mut web = host("web");
        web.access_lists = vec![list.id.clone()];
        web.access_users = vec![luis.id.clone()];
        let access = store.resolve(&web);
        let names: Vec<&str> = access.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, vec!["ana", "luis"]);
        // La misma red permitida y denegada: gana el deny.
        assert!(access.allow.is_empty());
        assert_eq!(access.deny, vec!["10.0.0.0/8"]);
    }

    #[test]
    fn el_htpasswd_se_escribe_y_se_limpia() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccessStore::load(&dir.path().join("access.json"));
        let ana = store
            .upsert_user(
                AccessUser {
                    id: String::new(),
                    name: "ana".into(),
                    hash: String::new(),
                    created_at_ms: 0,
                },
                Some("clave-ana"),
            )
            .unwrap();
        let mut web = host("web");
        web.access_users = vec![ana.id.clone()];
        let out = dir.path().join("htpasswd");
        store.sync(&[web.clone()], &out).unwrap();
        let body = std::fs::read_to_string(out.join("web.htpasswd")).unwrap();
        assert!(body.starts_with("ana:$apr1$"), "{body}");

        // Sin usuarios, el fichero del host desaparece.
        web.access_users.clear();
        store.sync(&[web], &out).unwrap();
        assert!(!out.join("web.htpasswd").exists());
    }

    #[test]
    fn un_id_peligroso_no_escribe_fuera() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccessStore::load(&dir.path().join("access.json"));
        let mut bad = host("../x");
        bad.access_users = vec!["ana".into()];
        let out = dir.path().join("htpasswd");
        store.sync(&[bad], &out).unwrap();
        assert!(!dir.path().join("x.htpasswd").exists());
    }
}
