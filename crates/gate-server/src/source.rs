//! Where a call comes from and who makes it: the source address (with the one trusted proxy's
//! `X-Forwarded-For`), the source-network check, client identification, and the headers every
//! response carries.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use gate_core::config::TlsSource;
use gate_core::policy::source_allowed;

use crate::app::{ApiError, App};
use crate::clients::{Client, TransportKind, cert_sha256};

/// Which listener a connection arrived on; set per listener.
#[derive(Debug, Clone, Copy, Default)]
pub struct ListenerInfo {
    pub tls: bool,
    pub unix: bool,
}

/// The client certificate a TLS connection presented, DER; set per connection.
#[derive(Debug, Clone, Default)]
pub struct PeerCert(pub Option<Arc<Vec<u8>>>);

/// The caller as the handlers see it.
#[derive(Debug, Clone)]
pub struct Source {
    /// The effective source address: the peer, or the address the trusted proxy forwarded.
    /// None on the unix socket.
    pub ip: Option<IpAddr>,
    pub unix: bool,
    pub cert: Option<Arc<Vec<u8>>>,
}

impl Source {
    /// The key rate limits count by.
    pub fn key(&self) -> String {
        match self.ip {
            Some(ip) => ip.to_string(),
            None => "unix".into(),
        }
    }
}

/// Paths any source may reach: the health check and ACME http-01 answers (the CA connects from
/// its own addresses).
fn exempt(path: &str) -> bool {
    path == "/healthz" || path.starts_with("/.well-known/acme-challenge/")
}

/// The rightmost address in `X-Forwarded-For`: the one the trusted proxy itself saw.
fn forwarded_for(headers: &HeaderMap) -> Option<IpAddr> {
    let mut last = None;
    for v in headers.get_all("x-forwarded-for") {
        let s = v.to_str().ok()?;
        last = s.rsplit(',').next().map(str::trim).map(str::to_string);
    }
    let s = last?;
    let s = s.trim_start_matches('[');
    let s = s.split(']').next().unwrap_or(s);
    s.parse()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
}

/// Work out the source, refuse one outside `server.allowed_sources`, and hand it to the handler.
pub async fn source_mw(State(app): State<Arc<App>>, mut req: Request, next: Next) -> Response {
    let info = req
        .extensions()
        .get::<ListenerInfo>()
        .copied()
        .unwrap_or_default();
    let cert = req.extensions().get::<PeerCert>().and_then(|p| p.0.clone());
    let cfg = &app.deps.cfg;
    let ip = if info.unix {
        None
    } else {
        let Some(peer) = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip())
        else {
            return ApiError::forbidden("the source address is unknown").into_response();
        };
        let peer = canonical(peer);
        let proxy = cfg.server.trusted_proxy.trim();
        if !proxy.is_empty() && proxy.parse::<IpAddr>().ok().map(canonical) == Some(peer) {
            match forwarded_for(req.headers()) {
                Some(ip) => Some(canonical(ip)),
                // A path any source may reach needs no client address: the proxy's host (setup's
                // health check, a monitor) asks it directly.
                None if exempt(req.uri().path()) => Some(peer),
                None => {
                    return ApiError::bad(
                        "the trusted proxy sent no usable X-Forwarded-For header",
                    )
                    .into_response();
                }
            }
        } else {
            Some(peer)
        }
    };
    if let Some(ip) = ip
        && !exempt(req.uri().path())
        && !source_allowed(&cfg.server.allowed_sources, ip)
    {
        return ApiError::forbidden(format!("{ip} is not in server.allowed_sources"))
            .into_response();
    }
    if !info.unix && !exempt(req.uri().path()) && !host_known(req.headers(), cfg) {
        return ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "unknown_host",
            "this server does not answer to that host name; add it to tls.names or set server.public_url",
        )
        .into_response();
    }
    req.extensions_mut().insert(Source {
        ip,
        unix: info.unix,
        cert,
    });
    next.run(req).await
}

/// Whether the Host header names this server: an IP address, a localhost name, the public
/// URL's host, or a name from `tls.names` or `tls.acme.domains`. Anything else is refused, so a
/// page on another site cannot reach this server by pointing its own name at this address (DNS
/// rebinding). A request without a Host header (HTTP/1.0 tools) passes.
fn host_known(headers: &HeaderMap, cfg: &gate_core::config::Config) -> bool {
    let Some(h) = headers.get(header::HOST) else {
        return true;
    };
    let Ok(h) = h.to_str() else {
        return false;
    };
    let name = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        match h.rsplit_once(':') {
            Some((n, p)) if p.bytes().all(|c| c.is_ascii_digit()) => n,
            _ => h,
        }
    };
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name.parse::<IpAddr>().is_ok() || name == "localhost" || name.ends_with(".localhost") {
        return true;
    }
    let public = cfg.public_host().to_ascii_lowercase();
    name == public
        || cfg
            .tls
            .names
            .iter()
            .chain(&cfg.tls.acme.domains)
            .any(|n| n.trim_end_matches('.').eq_ignore_ascii_case(&name))
}

/// An IPv4-mapped IPv6 address as plain IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Security headers on every response. HTML handlers set their own nonce CSP; everything else
/// gets one that allows nothing.
pub async fn headers_mw(State(app): State<Arc<App>>, req: Request, next: Next) -> Response {
    let tls = req
        .extensions()
        .get::<ListenerInfo>()
        .is_some_and(|i| i.tls)
        || (app.deps.cfg.tls.source == TlsSource::Proxy
            && app.deps.cfg.public_url().starts_with("https://"));
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    if !h.contains_key(header::CONTENT_SECURITY_POLICY) {
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
        );
    }
    if tls {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        );
    }
    res
}

/// Who is calling the client API, by the transports `[clients]` enables: the unix socket's
/// client header, a client certificate, a bearer token, or localhost without a token.
pub fn identify(app: &App, src: &Source, headers: &HeaderMap) -> Result<Client, ApiError> {
    let cfg = &app.deps.cfg.clients;
    if src.unix {
        if !cfg.ssh {
            return Err(ApiError::unauthorized(
                "SSH clients are turned off (clients.ssh = false)",
            ));
        }
        let name = headers
            .get(crate::CLIENT_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("the socket call names no client"))?;
        let id = headers
            .get(crate::CLIENT_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| ApiError::unauthorized("the socket call names no registration"))?;
        return match app.clients.get(name)? {
            Some(c) if c.transport == TransportKind::Ssh && !id.is_empty() && c.id == id => Ok(c),
            _ => Err(ApiError::unauthorized(format!(
                "{name:?} is not a registered SSH client, or its authorized_keys line belongs to a client that was removed"
            ))),
        };
    }
    if let Some(der) = &src.cert {
        if !cfg.mtls {
            return Err(ApiError::unauthorized(
                "certificate clients are turned off (clients.mtls = false)",
            ));
        }
        let name = (app.deps.client_cert_name)(der)
            .ok_or_else(|| ApiError::unauthorized("the client certificate names no client"))?;
        // The name finds the registration; only the certificate issued to it authenticates.
        let presented = cert_sha256(der);
        return match app.clients.get(&name)? {
            Some(c)
                if c.transport == TransportKind::Mtls
                    && c.cert_sha256.as_deref() == Some(presented.as_str()) =>
            {
                Ok(c)
            }
            _ => Err(ApiError::unauthorized(format!(
                "{name:?} is not a registered certificate client, or this certificate was not issued to it"
            ))),
        };
    }
    if let Some(auth) = headers.get(header::AUTHORIZATION) {
        if !cfg.token {
            return Err(ApiError::unauthorized(
                "token clients are turned off (clients.token = false)",
            ));
        }
        let token = auth
            .to_str()
            .ok()
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .ok_or_else(|| ApiError::unauthorized("Authorization must be \"Bearer <token>\""))?;
        return app
            .clients
            .authenticate_token(token)
            .ok_or_else(|| ApiError::unauthorized("unknown token"));
    }
    if cfg.localhost_open && src.ip.is_some_and(|ip| ip.is_loopback()) {
        return Ok(Client::local());
    }
    let mut ways = Vec::new();
    if cfg.token {
        ways.push("a bearer token");
    }
    if cfg.mtls {
        ways.push("a client certificate");
    }
    if cfg.ssh {
        ways.push("the SSH forced command");
    }
    if cfg.localhost_open {
        ways.push("a call from localhost");
    }
    Err(ApiError::unauthorized(if ways.is_empty() {
        "no client transport is enabled in [clients]".to_string()
    } else {
        format!("authenticate with {}", ways.join(" or "))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_for_takes_the_proxys_own_entry() {
        let mut h = HeaderMap::new();
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("127.0.0.1, 198.51.100.7"),
        );
        assert_eq!(forwarded_for(&h), Some("198.51.100.7".parse().unwrap()));
        h.insert(
            "x-forwarded-for",
            HeaderValue::from_static("[2001:db8::1]:443"),
        );
        assert_eq!(forwarded_for(&h), Some("2001:db8::1".parse().unwrap()));
        h.insert("x-forwarded-for", HeaderValue::from_static("nonsense"));
        assert_eq!(forwarded_for(&h), None);
        assert_eq!(forwarded_for(&HeaderMap::new()), None);
    }

    #[test]
    fn host_names() {
        let mut cfg = gate_core::config::Config::default();
        cfg.server.public_url = "https://gate.example.com".into();
        cfg.tls.names = vec!["vault-gate.example.net".into()];
        let ok = |h: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::HOST, HeaderValue::from_str(h).unwrap());
            host_known(&m, &cfg)
        };
        assert!(ok("gate.example.com"));
        assert!(ok("GATE.example.com:8443"));
        assert!(ok("vault-gate.example.net"));
        assert!(ok("192.0.2.10:8443"));
        assert!(ok("[2001:db8::1]:8443"));
        assert!(ok("localhost:8443"));
        assert!(!ok("attacker.example.org"));
        assert!(!ok("gate.example.com.attacker.example.org"));
        assert!(host_known(&HeaderMap::new(), &cfg));
    }

    #[test]
    fn mapped_addresses() {
        assert_eq!(
            canonical("::ffff:192.0.2.1".parse().unwrap()),
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        assert!(exempt("/healthz"));
        assert!(exempt("/.well-known/acme-challenge/abc"));
        assert!(!exempt("/setup"));
    }
}
