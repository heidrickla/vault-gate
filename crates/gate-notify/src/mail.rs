//! The email channel: a blocking SMTP transport, STARTTLS or implicit TLS by option.

use gate_core::plugin::Notice;
use gate_core::{Error, Result};
use lettre::message::{Mailbox, header::ContentType};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{Message, SmtpTransport, Transport};

use crate::http::TIMEOUT;
use crate::retry::{self, Fail};
use crate::text::{message, title};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Starttls,
    Tls,
    None,
}

impl Security {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "starttls" => Ok(Self::Starttls),
            "tls" => Ok(Self::Tls),
            "none" => Ok(Self::None),
            other => Err(Error::Invalid(format!(
                "email option \"security\" is {other:?}; use starttls, tls or none"
            ))),
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::Starttls => 587,
            Self::Tls => 465,
            Self::None => 25,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MailCfg {
    pub host: String,
    pub port: u16,
    pub security: Security,
    pub from: Mailbox,
    pub to: Vec<Mailbox>,
    pub username: Option<String>,
}

pub fn parse_mailbox(s: &str, what: &str) -> Result<Mailbox> {
    s.trim().parse().map_err(|e| {
        Error::Invalid(format!(
            "email option {what:?}: {s:?} is not an address ({e})"
        ))
    })
}

/// Build the transport. Fails for an unusable host name or TLS setup, never on the network.
pub fn transport(cfg: &MailCfg, password: Option<&str>) -> Result<SmtpTransport> {
    let bad = |e: lettre::transport::smtp::Error| Error::Backend(format!("smtp setup: {e}"));
    let b = match cfg.security {
        Security::Starttls => SmtpTransport::starttls_relay(&cfg.host).map_err(bad)?,
        Security::Tls => SmtpTransport::relay(&cfg.host).map_err(bad)?,
        Security::None => SmtpTransport::builder_dangerous(&cfg.host),
    };
    let mut b = b.port(cfg.port).timeout(Some(TIMEOUT));
    if let Some(user) = &cfg.username {
        b = b.credentials(Credentials::new(
            user.clone(),
            password.unwrap_or_default().to_string(),
        ));
    }
    Ok(b.build())
}

pub fn build_message(cfg: &MailCfg, n: &Notice) -> Result<Message> {
    let mut b = Message::builder().from(cfg.from.clone()).subject(title(n));
    for t in &cfg.to {
        b = b.to(t.clone());
    }
    b.header(ContentType::TEXT_PLAIN)
        .body(format!("{}\r\n", message(n)))
        .map_err(|e| Error::Invalid(format!("email: {e}")))
}

/// Send one message. Building it or the transport is a local failure; the SMTP exchange keeps
/// its cause (the reply's class, or why the connection failed) for `retry::decide`.
pub fn send(cfg: &MailCfg, password: Option<&str>, n: &Notice) -> std::result::Result<(), Fail> {
    let msg = build_message(cfg, n).map_err(Fail::local)?;
    transport(cfg, password)
        .map_err(Fail::local)?
        .send(&msg)
        .map(|_| ())
        .map_err(|e| Fail {
            error: Error::Backend(format!("smtp: {e}")),
            cause: retry::smtp_cause(&e),
        })
}
