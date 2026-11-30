// SPDX-License-Identifier: GPL-3.0-only
//! Panel authentication: a single user with email, argon2id password and optional TOTP.
//!
//! The first access creates the account (email + password). The email is only used to recover
//! the password: a single-use link, valid for 30 minutes, sent over SMTP if configured or
//! written to the log if not. The credentials live in `/data/auth.json` (0600) until SQLite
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

pub const SESSION_COOKIE: &str = "guaita_session";
/// Twelve hours; restarting the core loses every session anyway.
pub const SESSION_TTL_SECS: u64 = 12 * 60 * 60;
/// The recovery link expires after 30 minutes and only works once.
pub const RESET_TTL_SECS: u64 = 30 * 60;
const MAX_ATTEMPTS: usize = 5;
const ATTEMPT_WINDOW: Duration = Duration::from_secs(5 * 60);
const MIN_PASSWORD: usize = 10;
const MAX_PASSWORD: usize = 200;
const MAX_EMAIL: usize = 200;

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub setup_required: bool,
    pub authenticated: bool,
    pub totp_enabled: bool,
    /// Configured email (the panel shows it to confirm the account).
    pub email: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct TotpEnrollment {
    /// Base32, to type it by hand into the authenticator.
    pub secret: String,
    /// `otpauth://totp/...` for the QR code.
    pub url: String,
}

#[derive(Debug)]
pub enum AuthError {
    Unauthorized(String),
    RateLimited(u64),
    BadRequest(String),
    Internal(String),
}

impl AuthError {
    pub fn message(&self) -> String {
        match self {
            AuthError::Unauthorized(msg)
            | AuthError::BadRequest(msg)
            | AuthError::Internal(msg) => msg.clone(),
            AuthError::RateLimited(secs) => {
                format!("too many attempts; try again in {secs} s")
            }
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
    created_ms: u64,
}

#[derive(Debug, Clone)]
struct ResetToken {
    email: String,
    expires: Instant,
}

struct State {
    user: Option<UserRecord>,
    sessions: HashMap<String, Instant>,
    attempts: HashMap<String, VecDeque<Instant>>,
    resets: HashMap<String, ResetToken>,
    recoveries: HashMap<String, VecDeque<Instant>>,
}

pub struct Auth {
    path: PathBuf,
    state: Mutex<State>,
}

impl Auth {
    pub fn load(path: &Path) -> Self {
        let user = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str::<UserRecord>(&raw).ok());
        Self {
            path: path.to_path_buf(),
            state: Mutex::new(State {
                user,
                sessions: HashMap::new(),
                attempts: HashMap::new(),
                resets: HashMap::new(),
                recoveries: HashMap::new(),
            }),
        }
    }

    pub fn status(&self, token: Option<&str>) -> Status {
        let mut state = self.state.lock().unwrap();
        let authenticated = token.is_some_and(|token| valid_session(&mut state, token));
        Status {
            setup_required: state.user.is_none(),
            authenticated,
            totp_enabled: state
                .user
                .as_ref()
                .is_some_and(|user| user.totp_secret.is_some()),
            email: state.user.as_ref().map(|user| user.email.clone()),
        }
    }

    /// First access: creates the account. Returns the session token and, if requested, the TOTP
    /// enrollment (the secret is only shown here).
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

        if self.state.lock().unwrap().user.is_some() {
            return Err(AuthError::BadRequest("the panel is already set up".into()));
        }

        let password_hash = hash_password(password)?;
        let mut enrollment: Option<TotpEnrollment> = None;
        let mut totp_secret: Option<String> = None;
        if with_totp {
            let secret = Secret::generate();
            let encoded = secret.to_base32();
            let totp = build_totp(&encoded)?;
            enrollment = Some(TotpEnrollment {
                secret: encoded.clone(),
                url: totp
                    .to_url()
                    .map_err(|err| AuthError::Internal(format!("otpauth: {err}")))?,
            });
            totp_secret = Some(encoded);
        }

        let record = UserRecord {
            email,
            password_hash,
            totp_secret,
            created_ms: now_ms(),
        };
        self.save(&record)?;

        let session = random_token();
        {
            let mut state = self.state.lock().unwrap();
            if state.user.is_some() {
                return Err(AuthError::BadRequest("the panel is already set up".into()));
            }
            state.user = Some(record);
            state.attempts.remove(ip);
            state.sessions.insert(session.clone(), Instant::now());
        }
        Ok((session, enrollment))
    }

    pub fn login(
        &self,
        ip: &str,
        email: &str,
        password: &str,
        code: Option<&str>,
    ) -> Result<String, AuthError> {
        self.check_attempts(ip)?;

        let (record, totp_enabled) = {
            let state = self.state.lock().unwrap();
            let record = state
                .user
                .clone()
                .ok_or_else(|| AuthError::Unauthorized("the panel is not set up".into()))?;
            let totp_enabled = state.user.as_ref().is_some_and(|u| u.totp_secret.is_some());
            (record, totp_enabled)
        };

        // The password is always checked: the response time does not reveal whether the email exists.
        let password_ok = verify_password(password, &record.password_hash);
        let email = email.trim().to_lowercase();
        let email_ok = !email.is_empty()
            && constant_time_eq(email.as_bytes(), record.email.to_lowercase().as_bytes());
        let code_ok = if totp_enabled {
            match (record.totp_secret.as_deref(), code) {
                (Some(secret), Some(code)) => verify_totp(secret, code),
                _ => false,
            }
        } else {
            true
        };

        if !password_ok || !email_ok || !code_ok {
            let message = if !password_ok || !email_ok {
                "wrong email or password"
            } else {
                "wrong verification code"
            };
            self.record_failure(ip);
            return Err(AuthError::Unauthorized(message.into()));
        }

        let session = random_token();
        {
            let mut state = self.state.lock().unwrap();
            state.attempts.remove(ip);
            state.sessions.insert(session.clone(), Instant::now());
        }
        Ok(session)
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
        state.user.as_ref().map(|user| user.email.clone())
    }

    pub fn logout(&self, token: &str) {
        self.state.lock().unwrap().sessions.remove(token);
    }

    /// Generates a recovery link if the email matches. Returns `None` when it does not match
    /// so as not to reveal which email owns an account.
    pub fn request_reset(&self, ip: &str, email: &str) -> Result<Option<String>, AuthError> {
        self.check_recoveries(ip)?;
        let email = email.trim().to_lowercase();
        let user_email = self
            .state
            .lock()
            .unwrap()
            .user
            .as_ref()
            .map(|user| user.email.clone());

        let Some(configured) = user_email else {
            return Ok(None);
        };
        if configured.is_empty() || !constant_time_eq(configured.as_bytes(), email.as_bytes()) {
            return Ok(None);
        }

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

        let mut record = {
            let state = self.state.lock().unwrap();
            state
                .user
                .clone()
                .ok_or_else(|| AuthError::BadRequest("the panel is not set up".into()))?
        };
        if record.email != email {
            return Err(AuthError::Unauthorized("the link is invalid".into()));
        }
        record.password_hash = hash_password(password)?;
        self.save(&record)?;

        let mut state = self.state.lock().unwrap();
        state.user = Some(record);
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

    fn save(&self, record: &UserRecord) -> Result<(), AuthError> {
        let raw = serde_json::to_vec_pretty(record)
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

fn valid_session(state: &mut State, token: &str) -> bool {
    let now = Instant::now();
    state
        .sessions
        .retain(|_, expires| *expires + Duration::from_secs(SESSION_TTL_SECS) > now);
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

    #[test]
    fn sin_usuario_pide_configuracion() {
        let (auth, _dir) = temp_auth();
        let status = auth.status(None);
        assert!(status.setup_required && !status.authenticated);
        assert!(status.email.is_none());
    }

    #[test]
    fn el_primer_acceso_crea_la_cuenta() {
        let (auth, _dir) = temp_auth();
        let (session, totp) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(totp.is_none());
        assert!(auth.valid(&session));
        let status = auth.status(Some(&session));
        assert!(!status.setup_required && status.authenticated);
        assert_eq!(status.email.as_deref(), Some(EMAIL));
        // It can no longer be set up again.
        assert!(
            auth.setup("1.1.1.1", "otro@ejemplo.com", PASSWORD, false)
                .is_err()
        );
    }

    #[test]
    fn el_correo_se_valida_y_se_normaliza() {
        let (auth, _dir) = temp_auth();
        assert!(
            auth.setup("1.1.1.1", "sin-arroba", PASSWORD, false)
                .is_err()
        );
        assert!(auth.setup("1.1.1.1", "a@b", PASSWORD, false).is_err());
        let (_, _) = auth
            .setup("1.1.1.1", "  JO3L@Ejemplo.COM ", PASSWORD, false)
            .unwrap();
        assert_eq!(auth.status(None).email.as_deref(), Some(EMAIL));
    }

    #[test]
    fn la_contrasena_no_se_guarda_en_claro() {
        let (auth, dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let raw = std::fs::read_to_string(dir.path().join("auth.json")).unwrap();
        assert!(!raw.contains(PASSWORD));
        assert!(raw.contains("$argon2id$"), "{raw}");
        assert!(raw.contains(EMAIL));
    }

    #[test]
    fn login_y_logout() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        assert!(auth.login("1.1.1.1", EMAIL, "otra-cosa", None).is_err());
        let session = auth.login("1.1.1.1", EMAIL, PASSWORD, None).unwrap();
        assert!(auth.valid(&session));
        auth.logout(&session);
        assert!(!auth.valid(&session));
    }

    #[test]
    fn el_correo_forma_parte_del_login() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        // Someone else's email with the right password: no entry.
        assert!(
            auth.login("4.4.4.4", "otro@ejemplo.com", PASSWORD, None)
                .is_err()
        );
        // Nor without an email.
        assert!(auth.login("4.4.4.4", "", PASSWORD, None).is_err());
        // The email is compared ignoring case and surrounding spaces.
        assert!(
            auth.login("4.4.4.4", "  JO3L@EJEMPLO.COM ", PASSWORD, None)
                .is_ok()
        );
    }

    #[test]
    fn cinco_fallos_bloquean_cinco_minutos() {
        let (auth, _dir) = temp_auth();
        auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        for _ in 0..MAX_ATTEMPTS {
            assert!(
                auth.login("2.2.2.2", EMAIL, "nope-nope-nope", None)
                    .is_err()
            );
        }
        match auth.login("2.2.2.2", EMAIL, PASSWORD, None) {
            Err(AuthError::RateLimited(secs)) => assert!(secs > 0),
            other => panic!("it should have rate limited, {other:?}"),
        }
        assert!(auth.login("3.3.3.3", EMAIL, PASSWORD, None).is_ok());
    }

    #[test]
    fn totp_se_exige_si_esta_activado() {
        let (auth, _dir) = temp_auth();
        let (session, enrollment) = auth.setup("1.1.1.1", EMAIL, PASSWORD, true).unwrap();
        let enrollment = enrollment.expect("enrollment");
        assert!(auth.valid(&session));
        assert!(auth.status(Some(&session)).totp_enabled);

        assert!(auth.login("1.1.1.1", EMAIL, PASSWORD, None).is_err());
        assert!(
            auth.login("1.1.1.1", EMAIL, PASSWORD, Some("000000"))
                .is_err()
        );

        let totp = build_totp(&enrollment.secret).unwrap();
        let code = totp.generate_current().to_string();
        assert!(auth.login("1.1.1.1", EMAIL, PASSWORD, Some(&code)).is_ok());
        assert!(
            enrollment.url.starts_with("otpauth://totp/"),
            "{}",
            enrollment.url
        );
    }

    #[test]
    fn la_contrasena_corta_se_rechaza() {
        let (auth, _dir) = temp_auth();
        assert!(auth.setup("1.1.1.1", EMAIL, "corta", false).is_err());
    }

    #[test]
    fn recuperar_con_correo_ajeno_no_da_enlace() {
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
    fn el_enlace_cambia_la_contrasena_y_cierra_sesiones() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        let token = auth
            .request_reset("1.1.1.1", EMAIL)
            .unwrap()
            .expect("token");

        assert!(auth.reset_password(&token, "otra-contraseña-456").is_ok());
        assert!(!auth.valid(&session), "sessions must drop");
        assert!(auth.login("1.1.1.1", EMAIL, PASSWORD, None).is_err());
        assert!(auth.login("1.1.1.1", EMAIL, PASSWORD_NEW, None).is_ok());
        // A link only works once.
        assert!(
            auth.reset_password(&token, "tercera-contraseña-789")
                .is_err()
        );
    }

    const PASSWORD_NEW: &str = "otra-contraseña-456";

    #[test]
    fn el_enlace_caduca() {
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
    fn las_sesiones_caducan() {
        let (auth, _dir) = temp_auth();
        let (session, _) = auth.setup("1.1.1.1", EMAIL, PASSWORD, false).unwrap();
        {
            let mut state = auth.state.lock().unwrap();
            state.sessions.insert(
                session.clone(),
                Instant::now() - Duration::from_secs(SESSION_TTL_SECS + 1),
            );
        }
        assert!(!auth.valid(&session));
    }
}
