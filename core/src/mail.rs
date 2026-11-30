// SPDX-License-Identifier: GPL-3.0-only
//! Outgoing mail for password recovery.
//!
//! Configuration through the environment, no UI yet:
//! - `GUAITA_SMTP_URL`: `smtps://user:password@smtp.example.com:465` or `smtp://host:587`.
//! - `GUAITA_MAIL_FROM`: sender, for example `Guaita <panel@example.com>`.
//!
//! Without SMTP configured the core does not fail: the reset link is written to the log.

use lettre::message::Mailbox;
use lettre::{Message, SmtpTransport, Transport};

pub struct Mailer {
    transport: Option<SmtpTransport>,
    from: Option<Mailbox>,
}

impl Mailer {
    pub fn from_env() -> Self {
        let from = std::env::var("GUAITA_MAIL_FROM")
            .ok()
            .and_then(|value| value.parse::<Mailbox>().ok());
        let transport = std::env::var("GUAITA_SMTP_URL").ok().and_then(|url| {
            match SmtpTransport::from_url(&url) {
                Ok(builder) => Some(builder.build()),
                Err(err) => {
                    tracing::warn!(error = %err, "invalid GUAITA_SMTP_URL; mail disabled");
                    None
                }
            }
        });
        Self { transport, from }
    }

    pub fn configured(&self) -> bool {
        self.transport.is_some() && self.from.is_some()
    }

    /// Synchronous send: called from `spawn_blocking`.
    pub fn send_reset(&self, to: &str, link: &str) -> Result<(), String> {
        let (Some(transport), Some(from)) = (&self.transport, &self.from) else {
            return Err("SMTP not configured (GUAITA_SMTP_URL and GUAITA_MAIL_FROM)".into());
        };
        let to: Mailbox = to
            .parse()
            .map_err(|err| format!("invalid recipient: {err}"))?;
        let body = format!(
            "Someone requested a password change for the Guaita panel.\n\n\
             Open this link within the next 30 minutes:\n\n{link}\n\n\
             The link can only be used once. If you did not request it, ignore this email.\n"
        );
        let message = Message::builder()
            .from(from.clone())
            .to(to)
            .subject("Guaita: reset your password")
            .body(body)
            .map_err(|err| format!("message: {err}"))?;
        transport
            .send(&message)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}
