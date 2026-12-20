//! One configured `[[notify]]` entry: its validated options and what it sends.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use gate_core::config::{Notify, SecretRef};
use gate_core::plugin::{Notice, OptionsExt, Secrets};
use gate_core::{Error, Result};

use crate::http;
use crate::mail::{self, MailCfg, Security};
use crate::retry::Fail;
use crate::status;
use crate::util::{check_http_url, check_secret_url, redact};

pub const KINDS: [&str; 8] = [
    "ntfy", "gotify", "pushover", "email", "matrix", "discord", "slack", "webhook",
];

const PUSHOVER_ENDPOINT: &str = "https://api.pushover.net/1/messages.json";

enum Spec {
    Ntfy {
        url: String,
        topic: String,
        priority: Option<String>,
    },
    Gotify {
        url: String,
        priority: Option<u8>,
    },
    Pushover {
        endpoint: String,
        user: String,
    },
    Email(MailCfg),
    Matrix {
        homeserver: String,
        room: String,
    },
    Discord,
    Slack,
    Webhook {
        url: String,
        header: Option<String>,
        signing: Option<SecretRef>,
    },
}

pub struct Channel {
    kind: &'static str,
    /// Its identity (`status::identity`), and where to record how deliveries go.
    id: String,
    status: Option<PathBuf>,
    spec: Spec,
    credential: Option<SecretRef>,
    include_operation: bool,
    /// The operator's `server.outbound_proxy` (`host:port`); None sends directly.
    proxy: Option<String>,
    secrets: Arc<dyn Secrets>,
}

fn allowed(kind: &str, opts: &BTreeMap<String, String>, keys: &[&str]) -> Result<()> {
    for k in opts.keys() {
        if !keys.contains(&k.as_str()) {
            return Err(Error::Invalid(format!(
                "{kind} notification has an unknown option {k:?}; the options are {}",
                keys.join(", ")
            )));
        }
    }
    Ok(())
}

fn opt<'a>(opts: &'a BTreeMap<String, String>, key: &str) -> Option<&'a str> {
    opts.get(key).map(String::as_str).filter(|v| !v.is_empty())
}

fn need_credential(kind: &str, n: &Notify, what: &str) -> Result<()> {
    if n.credentials.is_none() {
        return Err(Error::Invalid(format!(
            "{kind} notification needs credentials ({what})"
        )));
    }
    Ok(())
}

fn priority_name(p: &str) -> bool {
    matches!(
        p,
        "1" | "2" | "3" | "4" | "5" | "min" | "low" | "default" | "high" | "max" | "urgent"
    )
}

impl Channel {
    /// The channel for `n`, sending through `proxy` (`host:port`) when one is given.
    pub fn new(n: &Notify, proxy: Option<&str>, secrets: Arc<dyn Secrets>) -> Result<Self> {
        let o = &n.options;
        let (kind, spec) = match n.kind.as_str() {
            "ntfy" => {
                allowed("ntfy", o, &["url", "topic", "priority"])?;
                let url = opt(o, "url").unwrap_or("https://ntfy.sh").to_string();
                check_http_url(&url, "ntfy option \"url\"")?;
                let topic = o.required("topic", "ntfy notification")?.to_string();
                let priority = opt(o, "priority").map(str::to_string);
                if let Some(p) = &priority
                    && !priority_name(p)
                {
                    return Err(Error::Invalid(format!(
                        "ntfy option \"priority\" is {p:?}; use 1 to 5, min, low, default, high, max or urgent"
                    )));
                }
                (
                    "ntfy",
                    Spec::Ntfy {
                        url,
                        topic,
                        priority,
                    },
                )
            }
            "gotify" => {
                allowed("gotify", o, &["url", "priority"])?;
                let url = o.required("url", "gotify notification")?.to_string();
                check_http_url(&url, "gotify option \"url\"")?;
                need_credential("gotify", n, "the application token")?;
                let priority = match opt(o, "priority") {
                    None => None,
                    Some(p) => {
                        Some(p.parse::<u8>().ok().filter(|v| *v <= 10).ok_or_else(|| {
                            Error::Invalid(format!(
                                "gotify option \"priority\" is {p:?}; use a number from 0 to 10"
                            ))
                        })?)
                    }
                };
                ("gotify", Spec::Gotify { url, priority })
            }
            "pushover" => {
                allowed("pushover", o, &["user", "endpoint"])?;
                let user = o.required("user", "pushover notification")?.to_string();
                need_credential("pushover", n, "the application token")?;
                let endpoint = opt(o, "endpoint").unwrap_or(PUSHOVER_ENDPOINT).to_string();
                check_http_url(&endpoint, "pushover option \"endpoint\"")?;
                ("pushover", Spec::Pushover { endpoint, user })
            }
            "email" => ("email", Spec::Email(email_cfg(n)?)),
            "matrix" => {
                allowed("matrix", o, &["homeserver", "room"])?;
                let homeserver = o.required("homeserver", "matrix notification")?.to_string();
                check_http_url(&homeserver, "matrix option \"homeserver\"")?;
                let room = o.required("room", "matrix notification")?.to_string();
                need_credential("matrix", n, "the access token")?;
                ("matrix", Spec::Matrix { homeserver, room })
            }
            "discord" => {
                allowed("discord", o, &[])?;
                need_credential("discord", n, "the webhook URL")?;
                ("discord", Spec::Discord)
            }
            "slack" => {
                allowed("slack", o, &[])?;
                need_credential("slack", n, "the incoming webhook URL")?;
                ("slack", Spec::Slack)
            }
            "webhook" => {
                allowed(
                    "webhook",
                    o,
                    &["url", "header", "signing_item", "signing_field"],
                )?;
                let url = o.required("url", "webhook notification")?.to_string();
                check_http_url(&url, "webhook option \"url\"")?;
                let header = opt(o, "header").map(str::to_string);
                match (&header, &n.credentials) {
                    (Some(_), None) => {
                        return Err(Error::Invalid(
                            "webhook option \"header\" needs credentials to use as its value"
                                .into(),
                        ));
                    }
                    (None, Some(_)) => {
                        return Err(Error::Invalid(
                            "webhook credentials are the value of a header; set option \"header\" to its name"
                                .into(),
                        ));
                    }
                    _ => {}
                }
                if let Some(h) = &header
                    && (h.eq_ignore_ascii_case("x-vault-gate-signature")
                        || h.eq_ignore_ascii_case("content-type")
                        || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
                {
                    return Err(Error::Invalid(format!(
                        "webhook option \"header\" {h:?} is not usable as a custom header name"
                    )));
                }
                let signing = match opt(o, "signing_item") {
                    Some(item) => Some(SecretRef {
                        item: item.to_string(),
                        field: opt(o, "signing_field").unwrap_or("password").to_string(),
                    }),
                    None if o.contains_key("signing_field") => {
                        return Err(Error::Invalid(
                            "webhook option \"signing_field\" needs option \"signing_item\"".into(),
                        ));
                    }
                    None => None,
                };
                (
                    "webhook",
                    Spec::Webhook {
                        url,
                        header,
                        signing,
                    },
                )
            }
            other => {
                return Err(Error::Invalid(format!(
                    "unknown notification kind {other:?}; the kinds are {}",
                    KINDS.join(", ")
                )));
            }
        };
        Ok(Self {
            kind,
            id: status::identity(n),
            status: None,
            spec,
            credential: n.credentials.clone(),
            include_operation: n.include_operation,
            proxy: proxy.map(str::to_string),
            secrets,
        })
    }

    /// Record each notice's final outcome in the status directory `dir`.
    pub fn with_status(mut self, dir: PathBuf) -> Self {
        self.status = Some(dir);
        self
    }

    /// The notice with what the channel is configured to withhold removed.
    fn shaped(&self, n: &Notice) -> Notice {
        let mut n = n.clone();
        if !self.include_operation {
            n.operation.clear();
            n.client.clear();
        }
        n
    }

    /// The HTTP request this channel would send (None for email), for tests and for `send`.
    fn request(
        &self,
        n: &Notice,
        cred: Option<&str>,
        signing: Option<&str>,
    ) -> Result<http::HttpReq> {
        let need = |what: &str| {
            cred.ok_or_else(|| Error::Invalid(format!("{} needs its {what}", self.kind)))
        };
        Ok(match &self.spec {
            Spec::Ntfy {
                url,
                topic,
                priority,
            } => http::ntfy(url, topic, priority.as_deref(), cred, n),
            Spec::Gotify { url, priority } => http::gotify(url, *priority, need("token")?, n),
            Spec::Pushover { endpoint, user } => http::pushover(endpoint, user, need("token")?, n),
            Spec::Matrix { homeserver, room } => {
                http::matrix(homeserver, room, need("access token")?, n)
            }
            Spec::Discord => {
                let hook = need("webhook URL")?;
                check_secret_url(hook, "the discord webhook URL")?;
                http::discord(hook, n)
            }
            Spec::Slack => {
                let hook = need("webhook URL")?;
                check_secret_url(hook, "the slack webhook URL")?;
                http::slack(hook, n)
            }
            Spec::Webhook {
                url,
                header,
                signing: _,
            } => {
                let hv = match (header, cred) {
                    (Some(h), Some(v)) => Some((h.as_str(), v)),
                    _ => None,
                };
                http::webhook(url, hv, signing, n)?
            }
            Spec::Email(_) => return Err(Error::Invalid("email has no HTTP request".into())),
        })
    }
}

fn email_cfg(n: &Notify) -> Result<MailCfg> {
    let o = &n.options;
    allowed(
        "email",
        o,
        &[
            "smtp_host",
            "smtp_port",
            "security",
            "from",
            "to",
            "username",
        ],
    )?;
    let host = o.required("smtp_host", "email notification")?.to_string();
    let security = Security::parse(opt(o, "security").unwrap_or("starttls"))?;
    let port = match opt(o, "smtp_port") {
        None => security.default_port(),
        Some(p) => p.parse::<u16>().ok().filter(|v| *v != 0).ok_or_else(|| {
            Error::Invalid(format!(
                "email option \"smtp_port\" is {p:?}; use a port number"
            ))
        })?,
    };
    let from = mail::parse_mailbox(o.required("from", "email notification")?, "from")?;
    let to_list = o.required("to", "email notification")?;
    let to = to_list
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|s| mail::parse_mailbox(s, "to"))
        .collect::<Result<Vec<_>>>()?;
    if to.is_empty() {
        return Err(Error::Invalid(
            "email option \"to\" lists no address".into(),
        ));
    }
    let username = opt(o, "username").map(str::to_string);
    match (&username, &n.credentials) {
        (Some(_), None) => {
            return Err(Error::Invalid(
                "email option \"username\" needs credentials holding the SMTP password".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(Error::Invalid(
                "email credentials are the SMTP password; set option \"username\" too".into(),
            ));
        }
        _ => {}
    }
    Ok(MailCfg {
        host,
        port,
        security,
        from,
        to,
        username,
    })
}

impl Channel {
    /// One attempt: read the secrets, build the request, send it. The error never holds a
    /// secret; its cause is kept for `retry::decide`.
    pub(crate) fn attempt(&self, n: &Notice) -> std::result::Result<(), Fail> {
        let n = self.shaped(n);
        let resolve = |r: &SecretRef| self.secrets.resolve(r).map_err(Fail::local);
        let cred = self.credential.as_ref().map(resolve).transpose()?;
        let signing = match &self.spec {
            Spec::Webhook {
                signing: Some(r), ..
            } => Some(resolve(r)?),
            _ => None,
        };
        let mut hide: Vec<&str> = cred.iter().map(String::as_str).collect();
        hide.extend(signing.as_deref());
        let result = match &self.spec {
            Spec::Email(cfg) => mail::send(cfg, cred.as_deref(), &n),
            _ => self
                .request(&n, cred.as_deref(), signing.as_deref())
                .map_err(Fail::local)
                .and_then(|r| http::send(&r, self.proxy.as_deref())),
        };
        result.map_err(|mut f| {
            if let Error::Backend(m) = &f.error {
                f.error = Error::Backend(format!("{}: {}", self.kind, redact(m, &hide)));
            }
            f
        })
    }

    pub fn kind(&self) -> &'static str {
        self.kind
    }

    /// One attempt and no retry, for `vault-gate notify test`.
    pub fn send(&self, n: &Notice) -> Result<()> {
        self.attempt(n).map_err(|f| f.error)
    }

    /// Record how a notice finally went (after any retry), for `doctor`.
    pub(crate) fn record(&self, outcome: &Result<()>) {
        if let Some(dir) = &self.status {
            status::record(dir, &self.id, self.kind, outcome);
        }
    }
}
