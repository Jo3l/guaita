// SPDX-License-Identifier: GPL-3.0-only
//! Panel accounts: email + argon2id password, optional TOTP and a role:
//! `admin` (everything), `operator` (runs the server, not its secrets) or `viewer` (reads).
//!
//! The first access creates the administrator (email + password). The email is only used to
//! recover the password: a single-use link, valid for 30 minutes, sent over SMTP if configured
//! or written to the log if not. Credentials live in `/data/auth.json` (0600) until SQLite
//! arrives; sessions and recovery links are in memory.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Builder, Secret, Totp};
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Uuid, Webauthn,
};

pub const SESSION_COOKIE: &str = "guaita_session";
/// A browser that proved its code once and asked to be remembered.
pub const DEVICE_COOKIE: &str = "guaita_device";
/// Twelve hours; restarting the core loses every session anyway.
pub const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
/// Thirty days: the code is asked again when the device expires or is revoked.
pub const DEVICE_TTL_SECS: u64 = 30 * 24 * 60 * 60;
const DEVICE_TTL_MS: u64 = DEVICE_TTL_SECS * 1000;
/// A forgotten device must not pile up forever: the oldest is dropped past this.
const MAX_DEVICES: usize = 20;
/// The recovery link expires after 30 minutes and only works once.
pub const RESET_TTL_SECS: u64 = 30 * 60;
const MAX_ATTEMPTS: usize = 5;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(5 * 60);
const MIN_PASSWORD: usize = 10;
const MAX_PASSWORD: usize = 200;
const MAX_EMAIL: usize = 200;
const MAX_USERS: usize = 50;
/// A WebAuthn ceremony is one round trip: five minutes is the library's own timeout.
const CEREMONY_TTL: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub setup_required: bool,
    pub authenticated: bool,
    pub totp_enabled: bool,
    /// Display hint for the sign-in form: an enabled account signs in with a verification code,
    /// so the field is offered from the first paint instead of after a second submit. It says
    /// nothing about *which* account, and it is always false once authenticated: there
    /// `totp_enabled` is the session's own answer.
    pub totp_hint: bool,
    /// Email of the session user (the panel shows it to confirm the account).
    pub email: Option<String>,
    /// `admin`, `operator` or `viewer`; `None` without a valid session.
    pub role: Option<String>,
    /// Anonymous only: this browser is remembered, so the form needs the password alone.
    /// Possession of the cookie is the proof; it says nothing about which account.
    pub device_trusted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpEnrollment {
    /// Base32, to type it by hand into the authenticator.
    pub secret: String,
    /// `otpauth://totp/...` for the QR code.
    pub url: String,
}

/// One account as the panel sees it: never the hash, never the TOTP secret.
#[derive(Debug, Clone, Serialize)]
pub struct UserView {
    pub email: String,
    pub role: String,
    pub totp: bool,
    pub disabled: bool,
    pub created_ms: u64,
    pub current: bool,
}

/// One registered passkey as the panel sees it: the credential itself stays opaque.
#[derive(Debug, Clone, Serialize)]
pub struct PasskeyView {
    /// Hex credential id: enough to identify and revoke it, useless on its own.
    pub id: String,
    pub name: String,
    pub created_ms: u64,
}

/// One remembered browser as the panel sees it. The cookie's token is never here: the file
/// keeps its SHA-256 and the panel shows the hash as the id to revoke.
#[derive(Debug, Clone, Serialize)]
pub struct DeviceView {
    pub id: String,
    pub name: String,
    pub created_ms: u64,
    pub last_used_ms: u64,
    pub expires_ms: u64,
    pub ip: String,
    /// The browser asking for the list: its own cookie.
    pub current: bool,
}

/// What the sign-in form sends. The device cookie is a browser that already proved its code;
/// `remember` is the label to store when the form asked to be remembered this time.
#[derive(Debug, Clone, Copy)]
pub struct LoginRequest<'a> {
    pub ip: &'a str,
    pub email: &'a str,
    pub password: &'a str,
    pub code: Option<&'a str>,
    pub device: Option<&'a str>,
    pub remember: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct LoginOutcome {
    pub session: String,
    /// A fresh cookie value when this browser was just remembered; the caller sets it.
    pub device: Option<String>,
    /// The code was skipped because the browser is remembered.
    pub trusted: bool,
}

#[derive(Debug)]
pub enum AuthError {
    Unauthorized(String),
    /// The password was right but the account still needs its TOTP code.
    TotpRequired,
    Forbidden(String),
    RateLimited(u64),
    BadRequest(String),
    Internal(String),
}

impl AuthError {
    pub fn message(&self) -> String {
        match self {
            AuthError::Unauthorized(msg)
            | AuthError::Forbidden(msg)
            | AuthError::BadRequest(msg)
            | AuthError::Internal(msg) => msg.clone(),
            AuthError::TotpRequired => "verification code required".into(),
            AuthError::RateLimited(secs) => {
                format!("too many attempts; try again in {secs} s")
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Admin,
    /// Runs the server — hosts, streams, rules, bans — but not the accounts or the sink tokens.
    Operator,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Operator => "operator",
            Role::Viewer => "viewer",
        }
    }

    fn parse(value: &str) -> Result<Role, AuthError> {
        match value.trim().to_lowercase().as_str() {
            "admin" => Ok(Role::Admin),
            "operator" => Ok(Role::Operator),
            "viewer" => Ok(Role::Viewer),
            _ => Err(AuthError::BadRequest(
                "the role must be admin, operator or viewer".into(),
            )),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UserRecord {
    #[serde(default)]
    email: String,
    password_hash: String,
    #[serde(default)]
    totp_secret: Option<String>,
    #[serde(default)]
    role: Role,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    created_ms: u64,
    /// Stable WebAuthn user handle, created the first time a passkey is registered.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    passkey_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    passkeys: Vec<StoredPasskey>,
    /// Browsers allowed to skip the code for [`DEVICE_TTL_SECS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    devices: Vec<StoredDevice>,
}

/// A remembered browser as it is written to `auth.json`: the SHA-256 of its cookie, never the
/// cookie. A copy of the file does not sign anybody in.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredDevice {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    created_ms: u64,
    #[serde(default)]
    last_used_ms: u64,
    #[serde(default)]
    expires_ms: u64,
    #[serde(default)]
    ip: String,
}

/// A passkey as it is written to `auth.json`: the library keeps the public key and the
/// signature counter inside `Passkey`, which serialises itself to JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskey {
    #[serde(default)]
    name: String,
    #[serde(default)]
    created_ms: u64,
    key: Passkey,
}

/// On-disk shape. Old installs have a bare `UserRecord`; [`Auth::load`] migrates it in memory
/// and the next save writes the list.
#[derive(Debug, Default, Serialize, Deserialize)]
struct AuthFile {
    #[serde(default)]
    users: Vec<UserRecord>,
}

#[derive(Debug, Clone)]
struct ResetToken {
    email: String,
    expires: Instant,
}

#[derive(Debug, Clone)]
struct Session {
    email: String,
    expires: Instant,
}

#[derive(Debug, Clone)]
struct PendingTotp {
    secret: String,
    expires: Instant,
}

struct State {
    users: Vec<UserRecord>,
    sessions: HashMap<String, Session>,
    attempts: HashMap<String, VecDeque<Instant>>,
    resets: HashMap<String, ResetToken>,
    recoveries: HashMap<String, VecDeque<Instant>>,
    pending_totp: HashMap<String, PendingTotp>,
    /// WebAuthn ceremonies waiting for the browser, keyed by their one-time id.
    passkey_flows: HashMap<String, PendingCeremony>,
}

/// A ceremony in flight: the challenge state the library needs to check the answer, plus
/// the account it belongs to. Kept in memory and dropped after one use, like the sessions.
enum Ceremony {
    Registration {
        email: String,
        state: PasskeyRegistration,
    },
    Authentication {
        email: String,
        state: PasskeyAuthentication,
    },
}

struct PendingCeremony {
    ceremony: Ceremony,
    expires: Instant,
}

pub struct Auth {
    path: PathBuf,
    state: Mutex<State>,
}

impl Auth {
    pub fn load(path: &Path) -> Self {
        let users = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| {
                let value: serde_json::Value = serde_json::from_str(&raw).ok()?;
                if value.get("users").is_some() {
                    serde_json::from_value::<AuthFile>(value)
                        .ok()
                        .map(|file| file.users)
                } else {
                    serde_json::from_value::<UserRecord>(value)
                        .ok()
                        .map(|record| vec![record])
                }
            })
            .unwrap_or_default();
        Self {
            path: path.to_path_buf(),
            state: Mutex::new(State {
                users,
                sessions: HashMap::new(),
                attempts: HashMap::new(),
                resets: HashMap::new(),
                recoveries: HashMap::new(),
                pending_totp: HashMap::new(),
                passkey_flows: HashMap::new(),
            }),
        }
    }

    pub fn status(&self, token: Option<&str>, device: Option<&str>) -> Status {
        let mut state = self.state.lock().unwrap();
        let authenticated = token
            .filter(|token| !token.is_empty())
            .is_some_and(|token| valid_session(&mut state, token));
        let user = if authenticated {
            token
                .and_then(|token| state.sessions.get(token))
                .and_then(|session| state.users.iter().find(|user| user.email == session.email))
                .cloned()
        } else {
            None
        };
        // The device cookie names no account: it is checked against every enabled one.
        let device_trusted = !authenticated
            && device
                .filter(|device| !device.is_empty())
                .map(hash_token)
                .is_some_and(|hash| {
                    let now = now_ms();
                    state
                        .users
                        .iter()
                        .any(|user| !user.disabled && device_matches(&user.devices, &hash, now))
                });
        Status {
            setup_required: state.users.is_empty(),
            authenticated,
            totp_enabled: user.as_ref().is_some_and(|user| user.totp_secret.is_some()),
            // Anonymous: some account uses a code, so the form can show the field from the
            // start. The challenge after the first submit stays as the fallback.
            totp_hint: !authenticated
                && state
                    .users
                    .iter()
                    .any(|user| !user.disabled && user.totp_secret.is_some()),
            email: user.as_ref().map(|user| user.email.clone()),
            role: user.as_ref().map(|user| user.role.as_str().to_string()),
            device_trusted,
        }
    }

    /// First access: creates the administrator. Returns the session token and, if requested,
    /// the TOTP enrollment (the secret is only shown here).
    pub fn setup(
        &self,
        ip: &str,
        email: &str,
        password: &str,
        with_totp: bool,
    ) -> Result<(String, Option<TotpEnrollment>), AuthError> {
        self.check_attempts(ip)?;
        let email = validate_email(email)?;
        validate_password(password)?;

        if !self.state.lock().unwrap().users.is_empty() {
            return Err(AuthError::BadRequest("the panel is already set up".into()));
        }

        let password_hash = hash_password(password)?;
        let mut enrollment: Option<TotpEnrollment> = None;
        let mut totp_secret: Option<String> = None;
        if with_totp {
            let secret = Secret::generate();
            let encoded = secret.to_base32();
            let totp = build_totp(&encoded)?;
            let url = totp
                .to_url()
                .map_err(|err| AuthError::Internal(format!("otpauth: {err}")))?;
            enrollment = Some(TotpEnrollment {
                secret: encoded.clone(),
                url,
            });
            totp_secret = Some(encoded);
        }

        let record = UserRecord {
            email,
            password_hash,
            totp_secret,
            role: Role::Admin,
            disabled: false,
            created_ms: now_ms(),
            passkey_id: String::new(),
            passkeys: Vec::new(),
            devices: Vec::new(),
        };

        let session = random_token();
        {
            let mut state = self.state.lock().unwrap();
            if !state.users.is_empty() {
                return Err(AuthError::BadRequest("the panel is already set up".into()));
            }
            state.users.push(record.clone());
            self.save(&state.users)?;
            state.attempts.remove(ip);
            state.sessions.insert(
                session.clone(),
                Session {
                    email: record.email.clone(),
                    expires: Instant::now() + Duration::from_secs(SESSION_TTL_SECS),
                },
            );
        }
        Ok((session, enrollment))
    }

    pub fn login(&self, req: &LoginRequest<'_>) -> Result<LoginOutcome, AuthError> {
        let LoginRequest {
            ip,
            email,
            password,
            code,
            device,
            remember,
        } = *req;
        self.check_attempts(ip)?;

        let wanted = email.trim().to_lowercase();
        let record = {
            let state = self.state.lock().unwrap();
            state
                .users
                .iter()
                .find(|user| constant_time_eq(user.email.as_bytes(), wanted.as_bytes()))
                .cloned()
        };

        // The password is always checked: the response time does not reveal whether the email
        // exists. A disabled account verifies too and is then rejected like a bad password.
        let stored = record
            .as_ref()
            .map(|record| record.password_hash.clone())
            .unwrap_or_else(|| dummy_hash().to_string());
        let password_ok = verify_password(password, &stored);
        let email_ok = record.is_some() && !wanted.is_empty();
        let totp_enabled = record
            .as_ref()
            .is_some_and(|user| user.totp_secret.is_some());
        // A remembered browser only replaces the code: the password was checked above.
        let device_hash = device.filter(|token| !token.is_empty()).map(hash_token);
        let trusted = totp_enabled
            && record.as_ref().is_some_and(|user| {
                device_hash
                    .as_deref()
                    .is_some_and(|hash| device_matches(&user.devices, hash, now_ms()))
            });
        let code_ok = if totp_enabled && !trusted {
            match (record.as_ref().and_then(|u| u.totp_secret.as_deref()), code) {
                (Some(secret), Some(code)) => verify_totp(secret, code),
                _ => false,
            }
        } else {
            true
        };
        let enabled = record.as_ref().is_some_and(|user| !user.disabled);

        // The panel is unauthenticated at this point, so `/api/auth/status` cannot know
        // whether this account uses TOTP. Answer with an explicit challenge instead of
        // "wrong code" so the form can reveal the code field. This is not a failed
        // attempt: the password was already verified.
        let code_missing =
            totp_enabled && !trusted && code.map(|value| value.trim().is_empty()).unwrap_or(true);
        if password_ok && email_ok && enabled && code_missing {
            return Err(AuthError::TotpRequired);
        }

        if !password_ok || !email_ok || !code_ok || !enabled {
            let message = if !password_ok || !email_ok || !enabled {
                "wrong email or password"
            } else {
                "wrong verification code"
            };
            self.record_failure(ip);
            return Err(AuthError::Unauthorized(message.into()));
        }

        let user = record.expect("checked above");
        let session = random_token();
        let mut remembered: Option<String> = None;
        {
            let mut state = self.state.lock().unwrap();
            state.attempts.remove(ip);
            if let Some(index) = state.users.iter().position(|held| held.email == user.email) {
                let now = now_ms();
                // Only a host that has a code has something for a device to skip.
                let remember = remember.filter(|_| totp_enabled);
                let mut changed = remember.is_some();
                {
                    let user = &mut state.users[index];
                    user.devices.retain(|held| held.expires_ms > now);
                    if let Some(hash) = device_hash.as_deref()
                        && let Some(held) = user.devices.iter_mut().find(|held| held.id == *hash)
                    {
                        held.last_used_ms = now;
                        held.ip = ip.to_string();
                        changed = true;
                    }
                    if let Some(label) = remember {
                        let token = random_token();
                        user.devices.push(StoredDevice {
                            id: hash_token(&token),
                            name: device_name(label),
                            created_ms: now,
                            last_used_ms: now,
                            expires_ms: now + DEVICE_TTL_MS,
                            ip: ip.to_string(),
                        });
                        // The oldest is dropped first: a forgotten browser is a stale one.
                        if user.devices.len() > MAX_DEVICES {
                            let extra = user.devices.len() - MAX_DEVICES;
                            user.devices.drain(..extra);
                        }
                        remembered = Some(token);
                    }
                }
                if changed {
                    self.save(&state.users)?;
                }
            }
            state.sessions.insert(
                session.clone(),
                Session {
                    email: user.email.clone(),
                    expires: Instant::now() + Duration::from_secs(SESSION_TTL_SECS),
                },
            );
        }
        Ok(LoginOutcome {
            session,
            device: remembered,
            trusted,
        })
    }

    /// Starts TOTP enrollment for an existing account. The secret is kept pending until
    /// [`Self::confirm_totp`] proves that the authenticator has it; a restart drops it.
    pub fn begin_totp(&self, email: &str) -> Result<TotpEnrollment, AuthError> {
        let email = email.trim().to_lowercase();
        {
            let mut state = self.state.lock().unwrap();
            let user = state
                .users
                .iter()
                .find(|user| user.email == email)
                .ok_or_else(|| {
                    AuthError::BadRequest("there is no account with that email".into())
                })?;
            if user.disabled {
                return Err(AuthError::Forbidden("the account is disabled".into()));
            }
            if user.totp_secret.is_some() {
                return Err(AuthError::BadRequest(
                    "two-factor authentication is already enabled".into(),
                ));
            }
            let now = Instant::now();
            state
                .pending_totp
                .retain(|_, pending| pending.expires > now);
        }

        let secret = Secret::generate().to_base32();
        let totp = build_totp(&secret)?;
        let url = totp
            .to_url()
            .map_err(|err| AuthError::Internal(format!("otpauth: {err}")))?;
        let enrollment = TotpEnrollment { url, secret };
        self.state.lock().unwrap().pending_totp.insert(
            email,
            PendingTotp {
                secret: enrollment.secret.clone(),
                expires: Instant::now() + Duration::from_secs(10 * 60),
            },
        );
        Ok(enrollment)
    }

    /// Finishes TOTP enrollment after checking a code from the pending secret.
    pub fn confirm_totp(&self, email: &str, code: &str) -> Result<(), AuthError> {
        let email = email.trim().to_lowercase();
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state
            .pending_totp
            .retain(|_, pending| pending.expires > now);
        let Some(pending) = state.pending_totp.get(&email).cloned() else {
            return Err(AuthError::BadRequest(
                "start the two-factor setup first".into(),
            ));
        };
        if !verify_totp(&pending.secret, code) {
            return Err(AuthError::Unauthorized("wrong verification code".into()));
        }
        let index = state
            .users
            .iter()
            .position(|user| user.email == email && !user.disabled)
            .ok_or_else(|| AuthError::Unauthorized("the account does not exist".into()))?;
        state.users[index].totp_secret = Some(pending.secret);
        self.save(&state.users)?;
        state.pending_totp.remove(&email);
        Ok(())
    }

    /// Turns TOTP off. Requires both the password and a current code.
    pub fn disable_totp(
        &self,
        email: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<(), AuthError> {
        let email = email.trim().to_lowercase();
        let mut state = self.state.lock().unwrap();
        let index = state
            .users
            .iter()
            .position(|user| user.email == email && !user.disabled)
            .ok_or_else(|| AuthError::Unauthorized("the account does not exist".into()))?;
        let user = &state.users[index];
        if !verify_password(password, &user.password_hash) {
            return Err(AuthError::Unauthorized("wrong password".into()));
        }
        let Some(secret) = user.totp_secret.as_deref() else {
            return Err(AuthError::BadRequest(
                "two-factor authentication is not enabled".into(),
            ));
        };
        if !verify_totp(secret, code.unwrap_or("")) {
            return Err(AuthError::Unauthorized("wrong verification code".into()));
        }
        state.users[index].totp_secret = None;
        // Nothing left for a device to skip, and it must not come back if the code is
        // enabled again later.
        state.users[index].devices.clear();
        self.save(&state.users)?;
        state.pending_totp.remove(&email);
        Ok(())
    }

    /// Passkeys registered on the session account, for the Account page.
    pub fn passkeys(&self, token: &str) -> Vec<PasskeyView> {
        let Some(email) = self.session_email(token) else {
            return Vec::new();
        };
        let state = self.state.lock().unwrap();
        state
            .users
            .iter()
            .find(|user| user.email == email)
            .map(|user| {
                user.passkeys
                    .iter()
                    .map(|passkey| PasskeyView {
                        id: hex(passkey.key.cred_id()),
                        name: passkey.name.clone(),
                        created_ms: passkey.created_ms,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Starts registering a passkey for the session account. The challenge state stays in
    /// memory, tied to the account and usable once.
    pub fn begin_passkey_registration(
        &self,
        webauthn: &Webauthn,
        token: &str,
    ) -> Result<(String, CreationChallengeResponse), AuthError> {
        let email = self
            .session_email(token)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let (handle, registered) = {
            let mut state = self.state.lock().unwrap();
            let index = state
                .users
                .iter()
                .position(|user| user.email == email && !user.disabled)
                .ok_or_else(|| AuthError::Forbidden("the account is disabled".into()))?;
            if state.users[index].passkey_id.is_empty() {
                // The WebAuthn user handle: stable for the life of the account, so a
                // credential kept in a phone still points at this user.
                state.users[index].passkey_id = Uuid::new_v4().to_string();
                self.save(&state.users)?;
            }
            let user = &state.users[index];
            (
                user.passkey_id.clone(),
                user.passkeys
                    .iter()
                    .map(|passkey| passkey.key.cred_id().clone())
                    .collect::<Vec<_>>(),
            )
        };
        let handle = Uuid::parse_str(&handle)
            .map_err(|err| AuthError::Internal(format!("passkey handle: {err}")))?;
        // Already registered passkeys are excluded, so the authenticator cannot enrol twice.
        let exclude = (!registered.is_empty()).then_some(registered);
        let (challenge, state) = webauthn
            .start_passkey_registration(handle, &email, &email, exclude)
            .map_err(|err| AuthError::Internal(format!("passkeys: {err}")))?;
        let flow = random_token();
        let mut guard = self.state.lock().unwrap();
        prune_flows(&mut guard);
        guard.passkey_flows.insert(
            flow.clone(),
            PendingCeremony {
                ceremony: Ceremony::Registration { email, state },
                expires: Instant::now() + CEREMONY_TTL,
            },
        );
        Ok((flow, challenge))
    }

    /// Finishes the registration after the authenticator signed the challenge.
    pub fn finish_passkey_registration(
        &self,
        webauthn: &Webauthn,
        token: &str,
        flow: &str,
        name: &str,
        credential: &RegisterPublicKeyCredential,
    ) -> Result<(), AuthError> {
        let email = self
            .session_email(token)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let state = {
            let mut guard = self.state.lock().unwrap();
            prune_flows(&mut guard);
            match guard.passkey_flows.remove(flow) {
                Some(PendingCeremony {
                    ceremony:
                        Ceremony::Registration {
                            email: owner,
                            state,
                        },
                    ..
                }) if owner == email => state,
                _ => {
                    return Err(AuthError::BadRequest(
                        "the passkey request expired; start again".into(),
                    ));
                }
            }
        };
        let passkey = webauthn
            .finish_passkey_registration(credential, &state)
            .map_err(|err| {
                tracing::warn!(error = %err, "passkey registration rejected");
                AuthError::Unauthorized("the passkey was rejected".into())
            })?;
        let mut guard = self.state.lock().unwrap();
        if guard.users.iter().any(|user| {
            user.passkeys
                .iter()
                .any(|held| held.key.cred_id() == passkey.cred_id())
        }) {
            return Err(AuthError::BadRequest(
                "that passkey is already registered".into(),
            ));
        }
        let index = guard
            .users
            .iter()
            .position(|user| user.email == email && !user.disabled)
            .ok_or_else(|| AuthError::Forbidden("the account is disabled".into()))?;
        guard.users[index].passkeys.push(StoredPasskey {
            name: passkey_name(name),
            created_ms: now_ms(),
            key: passkey,
        });
        self.save(&guard.users)
    }

    /// Starts a passkey sign-in. No session exists until the credential answers.
    pub fn begin_passkey_login(
        &self,
        webauthn: &Webauthn,
        ip: &str,
        email: &str,
    ) -> Result<(String, RequestChallengeResponse), AuthError> {
        self.check_attempts(ip)?;
        let wanted = email.trim().to_lowercase();
        let keys: Vec<Passkey> = {
            let state = self.state.lock().unwrap();
            let user = state
                .users
                .iter()
                .find(|user| constant_time_eq(user.email.as_bytes(), wanted.as_bytes()))
                .filter(|user| !user.disabled)
                .ok_or_else(|| AuthError::Unauthorized("wrong email or password".into()))?;
            user.passkeys
                .iter()
                .map(|passkey| passkey.key.clone())
                .collect()
        };
        if keys.is_empty() {
            return Err(AuthError::BadRequest(
                "this account has no passkey yet".into(),
            ));
        }
        let (challenge, state) = webauthn
            .start_passkey_authentication(&keys)
            .map_err(|err| AuthError::Internal(format!("passkeys: {err}")))?;
        let flow = random_token();
        let mut guard = self.state.lock().unwrap();
        prune_flows(&mut guard);
        guard.passkey_flows.insert(
            flow.clone(),
            PendingCeremony {
                ceremony: Ceremony::Authentication {
                    email: wanted,
                    state,
                },
                expires: Instant::now() + CEREMONY_TTL,
            },
        );
        Ok((flow, challenge))
    }

    /// Closes the sign-in: verifies the assertion, updates the signature counter and opens
    /// the session. A rejection counts as a failed attempt.
    pub fn finish_passkey_login(
        &self,
        webauthn: &Webauthn,
        ip: &str,
        flow: &str,
        credential: &PublicKeyCredential,
    ) -> Result<String, AuthError> {
        let (email, state) = {
            let mut guard = self.state.lock().unwrap();
            prune_flows(&mut guard);
            match guard.passkey_flows.remove(flow) {
                Some(PendingCeremony {
                    ceremony: Ceremony::Authentication { email, state },
                    ..
                }) => (email, state),
                _ => {
                    return Err(AuthError::BadRequest(
                        "the sign-in request expired; start again".into(),
                    ));
                }
            }
        };
        let result = match webauthn.finish_passkey_authentication(credential, &state) {
            Ok(result) => result,
            Err(err) => {
                tracing::warn!(error = %err, "passkey sign-in rejected");
                self.record_failure(ip);
                return Err(AuthError::Unauthorized("the passkey was rejected".into()));
            }
        };
        let mut guard = self.state.lock().unwrap();
        let index = guard
            .users
            .iter()
            .position(|user| user.email == email && !user.disabled)
            .ok_or_else(|| AuthError::Unauthorized("the account is disabled".into()))?;
        let Some(held) = guard.users[index]
            .passkeys
            .iter_mut()
            .find(|passkey| passkey.key.cred_id() == result.cred_id())
        else {
            return Err(AuthError::Unauthorized("the passkey was rejected".into()));
        };
        let changed = held.key.update_credential(&result) == Some(true);
        if changed {
            self.save(&guard.users)?;
        }
        let session = random_token();
        guard.sessions.insert(
            session.clone(),
            Session {
                email: email.clone(),
                expires: Instant::now() + Duration::from_secs(SESSION_TTL_SECS),
            },
        );
        guard.attempts.remove(ip);
        Ok(session)
    }

    /// Forgets a passkey. The credential id comes from [`Self::passkeys`].
    pub fn remove_passkey(&self, token: &str, id: &str) -> Result<(), AuthError> {
        let email = self
            .session_email(token)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let wanted = id.trim().to_lowercase();
        let mut guard = self.state.lock().unwrap();
        let index = guard
            .users
            .iter()
            .position(|user| user.email == email)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let before = guard.users[index].passkeys.len();
        guard.users[index]
            .passkeys
            .retain(|passkey| hex(passkey.key.cred_id()) != wanted);
        if guard.users[index].passkeys.len() == before {
            return Err(AuthError::BadRequest("there is no such passkey".into()));
        }
        self.save(&guard.users)
    }

    /// Remembered browsers of the session account, newest use first. Expired ones are hidden
    /// (the record itself goes on the next sign-in or enrolment).
    pub fn devices(&self, session: &str, device: Option<&str>) -> Vec<DeviceView> {
        let Some(email) = self.session_email(session) else {
            return Vec::new();
        };
        let current = device.filter(|token| !token.is_empty()).map(hash_token);
        let now = now_ms();
        let state = self.state.lock().unwrap();
        let Some(user) = state.users.iter().find(|user| user.email == email) else {
            return Vec::new();
        };
        let mut list: Vec<DeviceView> = user
            .devices
            .iter()
            .filter(|held| held.expires_ms > now)
            .map(|held| DeviceView {
                id: held.id.clone(),
                name: held.name.clone(),
                created_ms: held.created_ms,
                last_used_ms: held.last_used_ms,
                expires_ms: held.expires_ms,
                ip: held.ip.clone(),
                current: current.as_deref() == Some(held.id.as_str()),
            })
            .collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.last_used_ms));
        list
    }

    /// Forgets a browser. It goes back to typing the code on its next sign-in.
    pub fn revoke_device(&self, session: &str, id: &str) -> Result<(), AuthError> {
        let email = self
            .session_email(session)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let wanted = id.trim().to_lowercase();
        let mut state = self.state.lock().unwrap();
        let index = state
            .users
            .iter()
            .position(|user| user.email == email)
            .ok_or_else(|| AuthError::Unauthorized("not authenticated".into()))?;
        let before = state.users[index].devices.len();
        state.users[index].devices.retain(|held| held.id != wanted);
        if state.users[index].devices.len() == before {
            return Err(AuthError::BadRequest("there is no such device".into()));
        }
        self.save(&state.users)
    }

    pub fn valid(&self, token: &str) -> bool {
        if token.is_empty() {
            return false;
        }
        let mut state = self.state.lock().unwrap();
        valid_session(&mut state, token)
    }

    /// Session email, to sign the audit trail.
    pub fn session_email(&self, token: &str) -> Option<String> {
        let mut state = self.state.lock().unwrap();
        if !valid_session(&mut state, token) {
            return None;
        }
        state
            .sessions
            .get(token)
            .map(|session| session.email.clone())
    }

    /// `admin`, `operator` or `viewer` for a live session.
    pub fn session_role(&self, token: &str) -> Option<String> {
        let mut state = self.state.lock().unwrap();
        if !valid_session(&mut state, token) {
            return None;
        }
        let email = state.sessions.get(token)?.email.clone();
        state
            .users
            .iter()
            .find(|user| user.email == email)
            .map(|user| user.role.as_str().to_string())
    }

    pub fn logout(&self, token: &str) {
        self.state.lock().unwrap().sessions.remove(token);
    }

    /// Accounts for the Users page. `current` marks the session user.
    pub fn users(&self, current: Option<&str>) -> Vec<UserView> {
        let state = self.state.lock().unwrap();
        let mut list: Vec<UserView> = state
            .users
            .iter()
            .map(|user| UserView {
                email: user.email.clone(),
                role: user.role.as_str().to_string(),
                totp: user.totp_secret.is_some(),
                disabled: user.disabled,
                created_ms: user.created_ms,
                current: current.is_some_and(|email| email == user.email),
            })
            .collect();
        list.sort_by(|a, b| a.email.cmp(&b.email));
        list
    }

    /// Adds an account. The API has already checked that the caller is an admin.
    pub fn add_user(&self, email: &str, password: &str, role: &str) -> Result<(), AuthError> {
        let email = validate_email(email)?;
        validate_password(password)?;
        let role = Role::parse(role)?;
        let hash = hash_password(password)?;
        let mut state = self.state.lock().unwrap();
        if state.users.len() >= MAX_USERS {
            return Err(AuthError::BadRequest(format!(
                "at most {MAX_USERS} accounts"
            )));
        }
        if state.users.iter().any(|user| user.email == email) {
            return Err(AuthError::BadRequest("that email already exists".into()));
        }
        state.users.push(UserRecord {
            email,
            password_hash: hash,
            totp_secret: None,
            role,
            disabled: false,
            created_ms: now_ms(),
            passkey_id: String::new(),
            passkeys: Vec::new(),
            devices: Vec::new(),
        });
        self.save(&state.users)
    }

    /// Changes role, disabled flag and/or password. Never leaves the panel without an admin.
    pub fn update_user(
        &self,
        email: &str,
        role: Option<&str>,
        disabled: Option<bool>,
        password: Option<&str>,
    ) -> Result<(), AuthError> {
        let email = email.trim().to_lowercase();
        let role = role.map(Role::parse).transpose()?;
        if let Some(password) = password {
            validate_password(password)?;
        }
        let mut state = self.state.lock().unwrap();
        let index = state
            .users
            .iter()
            .position(|user| user.email == email)
            .ok_or_else(|| AuthError::BadRequest("there is no account with that email".into()))?;
        let mut candidate = state.users[index].clone();
        if let Some(role) = role {
            candidate.role = role;
        }
        if let Some(disabled) = disabled {
            candidate.disabled = disabled;
        }
        if let Some(password) = password {
            candidate.password_hash = hash_password(password)?;
            // A new password is a new trust decision: every remembered browser proves itself
            // again with a code.
            candidate.devices.clear();
        }
        let mut next = state.users.clone();
        next[index] = candidate.clone();
        if !has_admin(&next) {
            return Err(AuthError::BadRequest(
                "at least one active administrator is required".into(),
            ));
        }
        state.users = next;
        self.save(&state.users)?;
        if candidate.disabled || password.is_some() {
            state.sessions.retain(|_, session| session.email != email);
        }
        Ok(())
    }

    /// Deletes an account. The caller cannot delete itself and the last admin cannot leave.
    pub fn delete_user(&self, email: &str, actor: &str) -> Result<(), AuthError> {
        let email = email.trim().to_lowercase();
        if email == actor.trim().to_lowercase() {
            return Err(AuthError::BadRequest(
                "you cannot delete your own account".into(),
            ));
        }
        let mut state = self.state.lock().unwrap();
        let index = state
            .users
            .iter()
            .position(|user| user.email == email)
            .ok_or_else(|| AuthError::BadRequest("there is no account with that email".into()))?;
        let mut next = state.users.clone();
        next.remove(index);
        if !has_admin(&next) {
            return Err(AuthError::BadRequest(
                "at least one active administrator is required".into(),
            ));
        }
        state.users = next;
        self.save(&state.users)?;
        state.sessions.retain(|_, session| session.email != email);
        Ok(())
    }

    /// Generates a recovery link if the email matches. Returns `None` when it does not match
    /// so as not to reveal which email owns an account.
    pub fn request_reset(&self, ip: &str, email: &str) -> Result<Option<String>, AuthError> {
        self.check_recoveries(ip)?;
        let email = email.trim().to_lowercase();
        let configured = {
            let state = self.state.lock().unwrap();
            state
                .users
                .iter()
                .find(|user| {
                    !user.disabled && constant_time_eq(user.email.as_bytes(), email.as_bytes())
                })
                .map(|user| user.email.clone())
        };

        let Some(configured) = configured else {
            return Ok(None);
        };

        let token = random_token();
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.resets.retain(|_, reset| reset.expires > now);
        state.resets.insert(
            token.clone(),
            ResetToken {
                email: configured,
                expires: now + Duration::from_secs(RESET_TTL_SECS),
            },
        );
        Ok(Some(token))
    }

    /// Changes the password with a recovery link. Closes every session.
    pub fn reset_password(&self, token: &str, password: &str) -> Result<(), AuthError> {
        validate_password(password)?;
        self.check_attempts("reset")?;

        let email = {
            let mut state = self.state.lock().unwrap();
            let now = Instant::now();
            match state.resets.remove(token) {
                Some(reset) if reset.expires > now => reset.email,
                _ => {
                    drop(state);
                    self.record_failure("reset");
                    return Err(AuthError::Unauthorized(
                        "the link is invalid or has expired".into(),
                    ));
                }
            }
        };

        let mut state = self.state.lock().unwrap();
        let Some(index) = state.users.iter().position(|user| user.email == email) else {
            return Err(AuthError::Unauthorized("the link is invalid".into()));
        };
        state.users[index].password_hash = hash_password(password)?;
        state.users[index].devices.clear();
        self.save(&state.users)?;
        state.sessions.clear();
        state.attempts.remove("reset");
        Ok(())
    }

    fn check_attempts(&self, ip: &str) -> Result<(), AuthError> {
        let state = self.state.lock().unwrap();
        let Some(attempts) = state.attempts.get(ip) else {
            return Ok(());
        };
        let now = Instant::now();
        let recent: Vec<Instant> = attempts
            .iter()
            .filter(|when| now.duration_since(**when) < ATTEMPT_WINDOW)
            .copied()
            .collect();
        if recent.len() < MAX_ATTEMPTS {
            return Ok(());
        }
        let oldest = recent.iter().min().copied().unwrap_or(now);
        let retry = ATTEMPT_WINDOW
            .saturating_sub(now.duration_since(oldest))
            .as_secs()
            .max(1);
        Err(AuthError::RateLimited(retry))
    }

    fn check_recoveries(&self, ip: &str) -> Result<(), AuthError> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        let attempts = state.recoveries.entry(ip.to_string()).or_default();
        attempts.retain(|when| now.duration_since(*when) < ATTEMPT_WINDOW);
        if attempts.len() >= MAX_ATTEMPTS {
            let oldest = attempts.front().copied().unwrap_or(now);
            let retry = ATTEMPT_WINDOW
                .saturating_sub(now.duration_since(oldest))
                .as_secs()
                .max(1);
            return Err(AuthError::RateLimited(retry));
        }
        attempts.push_back(now);
        Ok(())
    }

    fn record_failure(&self, ip: &str) {
        let mut state = self.state.lock().unwrap();
        let attempts = state.attempts.entry(ip.to_string()).or_default();
        let now = Instant::now();
        attempts.retain(|when| now.duration_since(*when) < ATTEMPT_WINDOW);
        attempts.push_back(now);
    }

    fn save(&self, users: &[UserRecord]) -> Result<(), AuthError> {
        let raw = serde_json::to_vec_pretty(&AuthFile {
            users: users.to_vec(),
        })
        .map_err(|err| AuthError::Internal(format!("auth.json: {err}")))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|err| AuthError::Internal(format!("auth.json: {err}")))?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, raw)
            .map_err(|err| AuthError::Internal(format!("auth.json: {err}")))?;
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| AuthError::Internal(format!("auth.json: {err}")))?;
        }
        std::fs::rename(&tmp, &self.path)
            .map_err(|err| AuthError::Internal(format!("auth.json: {err}")))?;
        Ok(())
    }
}

/// A passkey name is a label for the panel: trimmed, bounded and never empty.
fn passkey_name(name: &str) -> String {
    let name: String = name.trim().chars().take(60).collect();
    if name.is_empty() {
        "passkey".to_string()
    } else {
        name
    }
}

/// A device label is whatever the browser said it is: bounded, printable and never empty.
fn device_name(label: &str) -> String {
    let name: String = label
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect();
    if name.is_empty() {
        "browser".to_string()
    } else {
        name
    }
}

/// The cookie is the token; the file keeps its SHA-256, so a leaked `auth.json` signs nobody in.
fn hash_token(token: &str) -> String {
    hex(ring::digest::digest(&ring::digest::SHA256, token.as_bytes()).as_ref())
}

fn device_matches(devices: &[StoredDevice], hash: &str, now: u64) -> bool {
    devices
        .iter()
        .any(|held| held.expires_ms > now && constant_time_eq(held.id.as_bytes(), hash.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Drops the ceremonies nobody finished.
fn prune_flows(state: &mut State) {
    let now = Instant::now();
    state.passkey_flows.retain(|_, flow| flow.expires > now);
}

fn has_admin(users: &[UserRecord]) -> bool {
    users
        .iter()
        .any(|user| user.role == Role::Admin && !user.disabled)
}

fn valid_session(state: &mut State, token: &str) -> bool {
    let now = Instant::now();
    state.sessions.retain(|_, session| session.expires > now);
    state.sessions.contains_key(token)
}

fn validate_email(email: &str) -> Result<String, AuthError> {
    let email = email.trim().to_lowercase();
    if email.is_empty() || email.len() > MAX_EMAIL {
        return Err(AuthError::BadRequest("the email is required".into()));
    }
    let Some((local, domain)) = email.split_once('@') else {
        return Err(AuthError::BadRequest("the email is not valid".into()));
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || email.chars().any(|c| c.is_whitespace() || c.is_control())
        || email.matches('@').count() != 1
    {
        return Err(AuthError::BadRequest("the email is not valid".into()));
    }
    Ok(email)
}

fn validate_password(password: &str) -> Result<(), AuthError> {
    let len = password.chars().count();
    if len < MIN_PASSWORD {
        return Err(AuthError::BadRequest(format!(
            "the password needs at least {MIN_PASSWORD} characters"
        )));
    }
    if len > MAX_PASSWORD {
        return Err(AuthError::BadRequest(format!(
            "the password cannot exceed {MAX_PASSWORD} characters"
        )));
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String, AuthError> {
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|hash| hash.to_string())
        .map_err(|err| AuthError::Internal(format!("argon2: {err}")))
}

/// A valid hash to verify against when the email does not exist, so the login takes the same
/// time whether the account is there or not.
fn dummy_hash() -> &'static str {
    static DUMMY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    DUMMY.get_or_init(|| {
        hash_password("guaita-dummy-password")
            .unwrap_or_else(|_| "$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$Zm9v".to_string())
    })
}

fn verify_password(password: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

fn build_totp(secret_base32: &str) -> Result<Totp, AuthError> {
    let secret = Secret::try_from_base32(secret_base32)
        .map_err(|err| AuthError::Internal(format!("TOTP: {err}")))?;
    Builder::new()
        .with_secret(secret)
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_issuer(Some("Guaita"))
        .with_account_name("admin")
        .build()
        .map_err(|err| AuthError::Internal(format!("TOTP: {err}")))
}

fn verify_totp(secret_base32: &str, code: &str) -> bool {
    let Ok(totp) = build_totp(secret_base32) else {
        return false;
    };
    code.trim().len() == 6 && totp.check_current(code.trim()).is_some()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.ct_eq(b).into()
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("system entropy");
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWORD: &str = "contraseña-larga-123";
    const EMAIL: &str = "jo3l@ejemplo.com";

    fn temp_auth() -> (Auth, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let auth = Auth::load(&dir.path().join("auth.json"));
        (auth, dir)
    }

    /// A plain sign-in: no remembered browser and no request to be remembered.
    fn sign_in(
        auth: &Auth,
        ip: &str,
        email: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<LoginOutcome, AuthError> {
        auth.login(&LoginRequest {
            ip,
            email,
            password,
            code,
            device: None,
            remember: None,
        })
    }

    #[test]
    fn without_a_user_it_asks_for_setup() {
        let (auth, _dir) = temp_auth();
        let status = auth.status(None, None);
        assert!(status.setup_required && !status.authenticated);
        assert!(status.email.is_none());
        assert!(status.role.is_none());
        assert!(!status.device_trusted);
    }

    #[test]
    fn first_access_creates_the_administrator() {
        let (auth, _dir) = temp_auth();
        let (session, totp) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(totp.is_none());
        assert!(auth.valid(&session));
        let status = auth.status(Some(&session), None);
        assert!(!status.setup_required && status.authenticated);
        assert_eq!(status.email.as_deref(), Some(EMAIL));
        assert_eq!(status.role.as_deref(), Some("admin"));
        // It can no longer be set up again.
        assert!(
            auth.setup("1.1.1.1", "otro@ejemplo.com", PASSWORD, false)
                .is_err()
        );
    }

    #[test]
    fn the_email_is_validated_and_normalized() {
        let (auth, _dir) = temp_auth();
        assert!(
            auth.setup("1.1.1.1", "sin-arroba", PASSWORD, false)
                .is_err()
        );
        assert!(auth.setup("1.1.1.1", "a@b", PASSWORD, false).is_err());
        let (session, _) = auth
            .setup("1.1.1.1", "  JO3L@Ejemplo.COM ", PASSWORD, false)
            .unwrap();
        assert_eq!(auth.session_email(&session).as_deref(), Some(EMAIL));
    }

    #[test]
    fn the_password_is_never_stored_in_clear() {
        let (auth, dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let raw = std::fs::read_to_string(dir.path().join("auth.json")).unwrap();
        assert!(!raw.contains(PASSWORD));
        assert!(raw.contains("$argon2id$"), "{raw}");
        assert!(raw.contains(EMAIL));
        assert!(raw.contains("\"role\": \"admin\""), "{raw}");
    }

    #[test]
    fn login_and_logout() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(sign_in(&auth, "1.1.1.1", EMAIL, "otra-cosa", None).is_err());
        let session = sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, None)
            .unwrap()
            .session;
        assert!(auth.valid(&session));
        auth.logout(&session);
        assert!(!auth.valid(&session));
    }

    #[test]
    fn the_email_is_part_of_the_login() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(sign_in(&auth, "4.4.4.4", "otro@ejemplo.com", PASSWORD, None).is_err());
        assert!(sign_in(&auth, "4.4.4.4", "", PASSWORD, None).is_err());
        assert!(sign_in(&auth, "4.4.4.4", "  JO3L@EJEMPLO.COM ", PASSWORD, None).is_ok());
    }

    #[test]
    fn five_failures_ban_for_five_minutes() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        for _ in 0..MAX_ATTEMPTS {
            assert!(sign_in(&auth, "2.2.2.2", EMAIL, "nope-nope-nope", None).is_err());
        }
        match sign_in(&auth, "2.2.2.2", EMAIL, PASSWORD, None) {
            Err(AuthError::RateLimited(secs)) => assert!(secs > 0),
            other => panic!("it should have rate limited, {other:?}"),
        }
        assert!(sign_in(&auth, "3.3.3.3", EMAIL, PASSWORD, None).is_ok());
    }

    #[test]
    fn a_viewer_can_enter_but_not_manage() {
        let (auth, _dir) = temp_auth();
        let (admin, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        auth.add_user("visor@ejemplo.com", "visor-largo-123", "viewer")
            .unwrap();
        let viewer = sign_in(
            &auth,
            "2.2.2.2",
            "visor@ejemplo.com",
            "visor-largo-123",
            None,
        )
        .unwrap()
        .session;
        assert_eq!(auth.session_role(&viewer).as_deref(), Some("viewer"));
        assert_eq!(auth.session_role(&admin).as_deref(), Some("admin"));
        assert_eq!(auth.users(None).len(), 2);
    }

    #[test]
    fn the_last_administrator_cannot_be_removed() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(auth.update_user(EMAIL, Some("viewer"), None, None).is_err());
        assert!(auth.delete_user(EMAIL, "otro@ejemplo.com").is_err());
    }

    #[test]
    fn disabling_closes_the_users_sessions() {
        let (auth, _dir) = temp_auth();
        let (admin, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        auth.add_user("dos@ejemplo.com", "segunda-larga-123", "viewer")
            .unwrap();
        let session = sign_in(
            &auth,
            "2.2.2.2",
            "dos@ejemplo.com",
            "segunda-larga-123",
            None,
        )
        .unwrap()
        .session;
        auth.update_user("dos@ejemplo.com", None, Some(true), None)
            .unwrap();
        assert!(!auth.valid(&session));
        assert!(auth.valid(&admin));
        assert!(
            sign_in(
                &auth,
                "2.2.2.2",
                "dos@ejemplo.com",
                "segunda-larga-123",
                None
            )
            .is_err()
        );
    }

    #[test]
    fn the_sign_in_form_learns_that_a_code_is_part_of_it() {
        let (plain, _dir) = temp_auth();
        plain.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(
            !plain.status(None, None).totp_hint,
            "no account uses a code, so the field is not offered"
        );

        let (with_totp, _dir) = temp_auth();
        let (session, _) = with_totp.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        assert!(
            with_totp.status(None, None).totp_hint,
            "anonymous: the form has to know before the first submit"
        );
        assert!(
            !with_totp.status(Some(&session), None).totp_hint,
            "authenticated: the session answers for itself"
        );
    }

    #[test]
    fn totp_is_required_when_enabled() {
        let (auth, _dir) = temp_auth();
        let (session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        assert!(auth.valid(&session));
        assert!(auth.status(Some(&session), None).totp_enabled);

        assert!(
            matches!(
                sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, None),
                Err(AuthError::TotpRequired)
            ),
            "a correct password without a code asks for the second factor"
        );
        assert!(sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, Some("000000")).is_err());

        let totp = build_totp(&enrollment.secret).unwrap();
        let code = totp.generate_current().to_string();
        assert!(sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, Some(&code)).is_ok());
        assert!(
            enrollment.url.starts_with("otpauth://totp/"),
            "{}",
            enrollment.url
        );
    }

    #[test]
    fn totp_can_be_enabled_after_setup() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let enrollment = auth.begin_totp(EMAIL).unwrap();
        assert!(enrollment.url.starts_with("otpauth://totp/"));

        let totp = build_totp(&enrollment.secret).unwrap();
        let code = totp.generate_current().to_string();
        assert!(auth.confirm_totp(EMAIL, "000000").is_err());
        auth.confirm_totp(EMAIL, &code).unwrap();
        assert!(auth.status(Some(&session), None).totp_enabled);
        assert!(matches!(
            sign_in(&auth, "2.2.2.2", EMAIL, PASSWORD, None),
            Err(AuthError::TotpRequired)
        ));

        assert!(
            auth.disable_totp(EMAIL, "wrong-password", Some(&code))
                .is_err()
        );
        let code = totp.generate_current().to_string();
        auth.disable_totp(EMAIL, PASSWORD, Some(&code)).unwrap();
        assert!(!auth.status(Some(&session), None).totp_enabled);
        assert!(sign_in(&auth, "2.2.2.2", EMAIL, PASSWORD, None).is_ok());
    }

    #[test]
    fn passkey_login_requires_a_registered_passkey() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let service = crate::passkey::Service::new(None);
        let webauthn = service
            .for_request("guaita.example.com", Some("https"))
            .expect("a hostname is a valid relying party");
        assert!(matches!(
            auth.begin_passkey_login(&webauthn, "1.1.1.1", EMAIL),
            Err(AuthError::BadRequest(_))
        ));
        assert!(matches!(
            auth.begin_passkey_login(&webauthn, "1.1.1.1", "otro@ejemplo.com"),
            Err(AuthError::Unauthorized(_))
        ));
    }

    #[test]
    fn deleting_a_missing_passkey_fails() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(auth.passkeys(&session).is_empty());
        assert!(auth.remove_passkey(&session, "00").is_err());
        assert!(auth.remove_passkey("", "00").is_err());
    }

    #[test]
    fn totp_is_not_enabled_twice() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        assert!(auth.begin_totp(EMAIL).is_err());
    }

    #[test]
    fn a_short_password_is_rejected() {
        let (auth, _dir) = temp_auth();
        assert!(auth.setup("1.1.1.1", EMAIL, "corta", false).is_err());
    }

    #[test]
    fn recovering_with_someone_elses_email_gives_no_link() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(
            auth.request_reset("1.1.1.1", "otro@ejemplo.com")
                .unwrap()
                .is_none()
        );
        assert!(auth.request_reset("1.1.1.1", EMAIL).unwrap().is_some());
    }

    #[test]
    fn the_link_changes_the_password_and_closes_sessions() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let token = auth
            .request_reset("1.1.1.1", EMAIL)
            .unwrap()
            .expect("token");

        assert!(auth.reset_password(&token, "otra-contraseña-456").is_ok());
        assert!(!auth.valid(&session), "sessions must drop");
        assert!(sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, None).is_err());
        assert!(sign_in(&auth, "1.1.1.1", EMAIL, "otra-contraseña-456", None).is_ok());
        assert!(
            auth.reset_password(&token, "tercera-contraseña-789")
                .is_err()
        );
    }

    #[test]
    fn the_link_expires() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let token = auth
            .request_reset("1.1.1.1", EMAIL)
            .unwrap()
            .expect("token");
        {
            let mut state = auth.state.lock().unwrap();
            if let Some(reset) = state.resets.get_mut(&token) {
                reset.expires = Instant::now() - Duration::from_secs(1);
            }
        }
        assert!(auth.reset_password(&token, "otra-contraseña-456").is_err());
    }

    #[test]
    fn sessions_expire() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        {
            let mut state = auth.state.lock().unwrap();
            state.sessions.insert(
                session.clone(),
                Session {
                    email: EMAIL.to_string(),
                    expires: Instant::now() - Duration::from_secs(SESSION_TTL_SECS + 1),
                },
            );
        }
        assert!(!auth.valid(&session));
    }

    #[test]
    fn migrates_the_single_user_auth_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let hash = hash_password(PASSWORD).unwrap();
        std::fs::write(
            &path,
            format!("{{\"email\":\"{EMAIL}\",\"password_hash\":\"{hash}\",\"created_ms\":1}}"),
        )
        .unwrap();
        let auth = Auth::load(&path);
        assert!(!auth.status(None, None).setup_required);
        let session = sign_in(&auth, "1.1.1.1", EMAIL, PASSWORD, None)
            .expect("old record still logs in")
            .session;
        assert_eq!(
            auth.status(Some(&session), None).role.as_deref(),
            Some("admin")
        );
    }

    /// Signs in with a TOTP account and asks to remember this browser.
    fn remember_this_browser(auth: &Auth, enrollment: &TotpEnrollment) -> (String, String) {
        let code = build_totp(&enrollment.secret)
            .unwrap()
            .generate_current()
            .to_string();
        let outcome = auth
            .login(&LoginRequest {
                ip: "1.1.1.1",
                email: EMAIL,
                password: PASSWORD,
                code: Some(&code),
                device: None,
                remember: Some("Firefox en Linux"),
            })
            .unwrap();
        let device = outcome.device.expect("a remembered browser gets a cookie");
        (outcome.session, device)
    }

    fn with_device(device: Option<&str>) -> LoginRequest<'_> {
        LoginRequest {
            ip: "1.1.1.1",
            email: EMAIL,
            password: PASSWORD,
            code: None,
            device,
            remember: None,
        }
    }

    #[test]
    fn a_remembered_browser_skips_the_code() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);
        assert!(auth.valid(&session));

        // The anonymous form knows this browser already proved its code.
        let status = auth.status(None, Some(&device));
        assert!(status.device_trusted);
        assert!(status.totp_hint, "the panel still uses codes");
        assert!(!auth.status(None, None).device_trusted);
        assert!(!auth.status(None, Some("basura")).device_trusted);

        let again = auth.login(&with_device(Some(&device))).unwrap();
        assert!(again.trusted, "the code was skipped");
        assert!(auth.valid(&again.session));

        // The device replaces the code, never the password.
        let mut wrong = with_device(Some(&device));
        wrong.password = "otra-cosa-larga";
        assert!(auth.login(&wrong).is_err());
        // An unknown cookie asks for the code like any other browser.
        assert!(matches!(
            auth.login(&with_device(Some("00ff"))),
            Err(AuthError::TotpRequired)
        ));
    }

    #[test]
    fn the_device_list_names_the_browser_and_marks_it() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);

        let list = auth.devices(&session, Some(&device));
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "Firefox en Linux");
        assert_eq!(list[0].ip, "1.1.1.1");
        assert!(list[0].current);
        assert_eq!(list[0].expires_ms - list[0].created_ms, DEVICE_TTL_MS);
        assert!(!auth.devices(&session, None)[0].current);
        assert!(auth.devices("", None).is_empty());
    }

    #[test]
    fn the_file_keeps_the_hash_not_the_cookie() {
        let (auth, dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (_session, device) = remember_this_browser(&auth, &enrollment);

        let raw = std::fs::read_to_string(dir.path().join("auth.json")).unwrap();
        assert!(raw.contains("\"devices\""), "{raw}");
        assert!(raw.contains(&hash_token(&device)), "{raw}");
        assert!(
            !raw.contains(&device),
            "a copy of auth.json must sign nobody in"
        );
    }

    #[test]
    fn a_device_belongs_to_one_account() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (_session, device) = remember_this_browser(&auth, &enrollment);

        auth.add_user("otro@ejemplo.com", "otra-larga-123", "viewer")
            .unwrap();
        let other = auth.begin_totp("otro@ejemplo.com").unwrap();
        let code = build_totp(&other.secret)
            .unwrap()
            .generate_current()
            .to_string();
        auth.confirm_totp("otro@ejemplo.com", &code).unwrap();

        // The cookie of one account is nothing to the other one.
        assert!(matches!(
            auth.login(&LoginRequest {
                ip: "1.1.1.1",
                email: "otro@ejemplo.com",
                password: "otra-larga-123",
                code: None,
                device: Some(&device),
                remember: None,
            }),
            Err(AuthError::TotpRequired)
        ));
    }

    #[test]
    fn an_expired_device_asks_for_the_code() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);
        {
            let mut state = auth.state.lock().unwrap();
            state.users[0].devices[0].expires_ms = now_ms() - 1;
        }
        assert!(matches!(
            auth.login(&with_device(Some(&device))),
            Err(AuthError::TotpRequired)
        ));
        assert!(!auth.status(None, Some(&device)).device_trusted);
        assert!(
            auth.devices(&session, Some(&device)).is_empty(),
            "an expired device is not listed"
        );
    }

    #[test]
    fn revoking_a_device_asks_for_the_code_again() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);

        let id = auth.devices(&session, Some(&device))[0].id.clone();
        assert!(auth.revoke_device("", &id).is_err());
        assert!(auth.revoke_device(&session, "00").is_err());
        auth.revoke_device(&session, &id).unwrap();
        assert!(auth.devices(&session, None).is_empty());
        assert!(matches!(
            auth.login(&with_device(Some(&device))),
            Err(AuthError::TotpRequired)
        ));
    }

    #[test]
    fn a_new_password_forgets_every_device() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);

        auth.update_user(EMAIL, None, None, Some("nueva-larga-456"))
            .unwrap();
        assert!(auth.devices(&session, None).is_empty());
        assert!(matches!(
            auth.login(&with_device(Some(&device))),
            Err(AuthError::TotpRequired) | Err(AuthError::Unauthorized(_))
        ));
    }

    #[test]
    fn turning_the_code_off_forgets_every_device() {
        let (auth, _dir) = temp_auth();
        let (_session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        let (session, device) = remember_this_browser(&auth, &enrollment);
        let code = build_totp(&enrollment.secret)
            .unwrap()
            .generate_current()
            .to_string();
        auth.disable_totp(EMAIL, PASSWORD, Some(&code)).unwrap();
        assert!(auth.devices(&session, None).is_empty());
        assert!(!auth.status(None, Some(&device)).device_trusted);
    }
}
