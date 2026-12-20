//! The HTTP channels: each builds the exact request it would send (so tests can check it), and
//! one function sends a built request with a 10 second limit, directly or through the
//! operator's `server.outbound_proxy`, never through a proxy the environment names.

use std::sync::Arc;
use std::time::Duration;

use gate_core::plugin::Notice;
use gate_core::{Error, Result};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::Sha256;

use crate::retry::{self, Cause, Fail, RetryAfter};
use crate::text::{message, message_with, title};
use crate::util::{clean, discord_escape, html_escape, pct_encode, slack_escape};

pub const TIMEOUT: Duration = Duration::from_secs(10);

/// A request ready to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpReq {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpReq {
    fn new(method: &'static str, url: String) -> Self {
        Self {
            method,
            url,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn header(mut self, k: &str, v: impl Into<String>) -> Self {
        self.headers.push((k.to_string(), v.into()));
        self
    }

    fn json(mut self, v: &serde_json::Value) -> Self {
        self.body = v.to_string().into_bytes();
        self.header("Content-Type", "application/json")
    }
}

fn join(base: &str, tail: &str) -> String {
    format!(
        "{}/{}",
        base.trim_end_matches('/'),
        tail.trim_start_matches('/')
    )
}

/// The base64 of `user:password` for HTTP Basic.
fn basic(userpass: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = userpass.as_bytes();
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    format!("Basic {out}")
}

pub fn ntfy(
    url: &str,
    topic: &str,
    priority: Option<&str>,
    credential: Option<&str>,
    n: &Notice,
) -> HttpReq {
    let mut r = HttpReq::new("POST", join(url, &pct_encode(topic)))
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Title", title(n));
    if let Some(p) = priority {
        r = r.header("Priority", p);
    }
    if !n.url.is_empty() {
        r = r.header("Click", n.url.clone());
    }
    if let Some(c) = credential {
        // A token is sent as a bearer token; `user:password` as HTTP Basic.
        r = if c.starts_with("tk_") || !c.contains(':') {
            r.header("Authorization", format!("Bearer {c}"))
        } else {
            r.header("Authorization", basic(c))
        };
    }
    r.body = message(n).into_bytes();
    r
}

pub fn gotify(url: &str, priority: Option<u8>, token: &str, n: &Notice) -> HttpReq {
    let mut body = json!({
        "title": title(n),
        "message": message(n),
        "priority": priority.unwrap_or(5),
    });
    if !n.url.is_empty() {
        body["extras"] = json!({"client::notification": {"click": {"url": n.url}}});
    }
    HttpReq::new("POST", join(url, "message"))
        .header("X-Gotify-Key", token)
        .json(&body)
}

pub fn pushover(endpoint: &str, user: &str, token: &str, n: &Notice) -> HttpReq {
    let mut fields = vec![
        ("token", token.to_string()),
        ("user", user.to_string()),
        ("title", title(n)),
        ("message", message(n)),
    ];
    if !n.url.is_empty() {
        fields.push(("url", n.url.clone()));
        fields.push(("url_title", "Open the request".to_string()));
    }
    let body = fields
        .iter()
        .map(|(k, v)| format!("{k}={}", pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut r = HttpReq::new("POST", endpoint.to_string())
        .header("Content-Type", "application/x-www-form-urlencoded");
    r.body = body.into_bytes();
    r
}

pub fn matrix(homeserver: &str, room: &str, token: &str, n: &Notice) -> HttpReq {
    let txn: String = format!("vg-{}-{}", n.request_id, n.event)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let url = join(
        homeserver,
        &format!(
            "_matrix/client/v3/rooms/{}/send/m.room.message/{}",
            pct_encode(room),
            pct_encode(&txn)
        ),
    );
    let text = message(n);
    let html = if n.url.is_empty() {
        html_escape(&text)
    } else {
        // The link goes in as a real anchor; the rest of the line stays text.
        let lead = text.strip_suffix(&n.url).unwrap_or(&text);
        format!(
            "{}<a href=\"{}\">{}</a>",
            html_escape(lead),
            html_escape(&n.url),
            html_escape(&n.url)
        )
    };
    HttpReq::new("PUT", url)
        .header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "msgtype": "m.text",
            "body": text,
            "format": "org.matrix.custom.html",
            "formatted_body": html,
        }))
}

pub fn discord(webhook: &str, n: &Notice) -> HttpReq {
    HttpReq::new("POST", webhook.to_string()).json(&json!({
        "content": message_with(n, discord_escape),
        "allowed_mentions": {"parse": []},
    }))
}

pub fn slack(webhook: &str, n: &Notice) -> HttpReq {
    // The text is mrkdwn, where <!channel>, <@U...> and <url|label> act; & < > go as entities.
    HttpReq::new("POST", webhook.to_string()).json(&json!({"text": slack_escape(&message(n))}))
}

/// `sha256=<hex>` HMAC-SHA256 of the body.
pub fn signature(key: &str, body: &[u8]) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())
        .map_err(|e| Error::Invalid(format!("signing key: {e}")))?;
    mac.update(body);
    Ok(format!(
        "sha256={}",
        hex::encode(mac.finalize().into_bytes())
    ))
}

pub fn webhook(
    url: &str,
    header: Option<(&str, &str)>,
    signing: Option<&str>,
    n: &Notice,
) -> Result<HttpReq> {
    let body = serde_json::to_vec(n).map_err(|e| Error::Invalid(format!("webhook body: {e}")))?;
    let mut r = HttpReq::new("POST", url.to_string()).header("Content-Type", "application/json");
    if let Some((name, value)) = header {
        r = r.header(name, value);
    }
    if let Some(key) = signing {
        r = r.header("X-Vault-Gate-Signature", signature(key, &body)?);
    }
    r.body = body;
    Ok(r)
}

/// An agent for one request to `url`: through `proxy` (`host:port`, the operator's
/// `server.outbound_proxy`) unless `url` is on this host's loopback, otherwise directly.
#[allow(deprecated)]
fn agent(proxy: Option<&str>, url: &str) -> Result<ureq::Agent> {
    let proxy = gate_core::catalogue::proxy_for(proxy, url)
        .map(|a| {
            ureq::Proxy::new(&format!("http://{a}"))
                .map_err(|e| Error::Invalid(format!("outbound proxy {a}: {e}")))
        })
        .transpose()?;
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    let cfg = ureq::Agent::config_builder()
        // Set always: left unset, ureq takes a proxy from ALL_PROXY, HTTPS_PROXY or HTTP_PROXY.
        .proxy(proxy)
        .timeout_global(Some(TIMEOUT))
        // A redirect is never followed: a POST that is redirected becomes a GET the new address
        // may answer 200, so the notice would count as sent and never arrive, and the
        // credential in a header would go to wherever the answer points.
        .max_redirects(0)
        .http_status_as_error(false)
        .tls_config(tls)
        .build();
    Ok(ureq::Agent::new_with_config(cfg))
}

/// Send a built request. Any answer that is not 2xx is a failure; its cause (the status and any
/// `Retry-After`, or why the connection failed) goes to `retry::decide` as it is. `proxy` is the
/// operator's `server.outbound_proxy` (`host:port`), None for direct.
pub fn send(req: &HttpReq, proxy: Option<&str>) -> std::result::Result<(), Fail> {
    let mut b = ureq::http::Request::builder()
        .method(req.method)
        .uri(&req.url);
    for (k, v) in &req.headers {
        b = b.header(k.as_str(), v.as_str());
    }
    let request = b
        .body(req.body.clone())
        .map_err(|e| Fail::local(Error::Invalid(format!("request: {e}"))))?;
    let resp = agent(proxy, &req.url)
        .map_err(Fail::local)?
        .run(request)
        .map_err(|e| Fail {
            error: Error::Backend(e.to_string()),
            cause: retry::ureq_cause(&e),
        })?;
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let code = status.as_u16();
    let header = resp
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok());
    let error = if status.is_redirection() {
        format!(
            "HTTP {code} (a redirect; vault-gate does not follow it, so use the address it leads to)"
        )
    } else {
        let what = if code == 429 { " (rate limited)" } else { "" };
        match header {
            Some(h) => format!(
                "HTTP {code}{what}; Retry-After: {}",
                clean(h).chars().take(40).collect::<String>()
            ),
            None => format!("HTTP {code}{what}"),
        }
    };
    Err(Fail {
        error: Error::Backend(error),
        cause: Cause::Http {
            status: code,
            retry_after: header.and_then(RetryAfter::parse),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basic_auth_encoding() {
        assert_eq!(basic("alice:secret"), "Basic YWxpY2U6c2VjcmV0");
        assert_eq!(basic("a:b"), "Basic YTpi");
        assert_eq!(basic("ab:cd"), "Basic YWI6Y2Q=");
    }

    #[test]
    fn signature_is_hmac_sha256() {
        // RFC 4231 test case 2.
        assert_eq!(
            signature("Jefe", b"what do ya want for nothing?").unwrap(),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
