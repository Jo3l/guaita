// SPDX-License-Identifier: GPL-3.0-only
//! Correo saliente para la recuperación de contraseña.
//!
//! Configuración por entorno, sin UI todavía:
//! - `GUAITA_SMTP_URL`: `smtps://usuario:clave@smtp.ejemplo.com:465` o `smtp://host:587`.
//! - `GUAITA_MAIL_FROM`: remitente, por ejemplo `Guaita <panel@ejemplo.com>`.
//!
//! Sin SMTP configurado el core no falla: el enlace de recuperación se escribe en el log.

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
                    tracing::warn!(error = %err, "GUAITA_SMTP_URL invalida; correo desactivado");
                    None
                }
            }
        });
        Self { transport, from }
    }

    pub fn configured(&self) -> bool {
        self.transport.is_some() && self.from.is_some()
    }

    /// Envío síncrono: se llama desde `spawn_blocking`.
    pub fn send_reset(&self, to: &str, link: &str) -> Result<(), String> {
        let (Some(transport), Some(from)) = (&self.transport, &self.from) else {
            return Err("SMTP sin configurar (GUAITA_SMTP_URL y GUAITA_MAIL_FROM)".into());
        };
        let to: Mailbox = to
            .parse()
            .map_err(|err| format!("destinatario invalido: {err}"))?;
        let body = format!(
            "Alguien pidió cambiar la contraseña del panel de Guaita.\n\n\
             Abre este enlace en los próximos 30 minutos:\n\n{link}\n\n\
             El enlace solo sirve una vez. Si no lo pediste, ignora este correo.\n"
        );
        let message = Message::builder()
            .from(from.clone())
            .to(to)
            .subject("Guaita: recuperar la contraseña")
            .body(body)
            .map_err(|err| format!("mensaje: {err}"))?;
        transport
            .send(&message)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}
