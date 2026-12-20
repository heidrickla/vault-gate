//! One blocking HTTP client for the provider APIs and ACME: ureq over rustls with the aws-lc-rs
//! provider, Mozilla's roots plus any extra root the user configured, a global timeout, and a cap
//! on response bodies. Statuses are returned, not turned into errors, so callers can report the
//! API's own message. Each request goes directly, or through the operator's
//! `server.outbound_proxy`, as decided for its own URL ([`Client`]); never through a proxy the
//! environment names.

use std::time::Duration;

use gate_core::config::Config;
use gate_core::{Error, Result};
use rustls::pki_types::CertificateDer;
use serde_json::Value;

/// Largest response body read.
const MAX_BODY: u64 = 4 << 20;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub(crate) struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json(&self) -> Result<Value> {
        if self.body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&self.body)
            .map_err(|e| Error::Backend(format!("HTTP {}: not JSON: {e}", self.status)))
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The body shortened for an error message.
    pub fn snippet(&self) -> String {
        let t = self.text();
        let t = t.trim();
        let mut end = t.len().min(300);
        while !t.is_char_boundary(end) {
            end -= 1;
        }
        t[..end].to_string()
    }
}

/// How the service's own calls (ACME, the DNS provider APIs) leave this host: directly, or
/// through the operator's `server.outbound_proxy`. This host's loopback is always direct.
#[derive(Debug, Clone, Default)]
pub(crate) struct Egress {
    /// The proxy's `host:port`, and the proxy built from it.
    proxy: Option<(String, ureq::Proxy)>,
}

impl Egress {
    /// The configuration's `server.outbound_proxy`, or direct when it is empty.
    pub fn from_config(cfg: &Config) -> Result<Self> {
        Self::through(cfg.outbound_proxy()?.as_deref())
    }

    /// Through the proxy at `host:port`, or direct for None.
    pub fn through(proxy: Option<&str>) -> Result<Self> {
        let proxy = match proxy {
            None => None,
            Some(a) => Some((
                a.to_string(),
                ureq::Proxy::new(&format!("http://{a}"))
                    .map_err(|e| Error::Invalid(format!("outbound proxy {a}: {e}")))?,
            )),
        };
        Ok(Self { proxy })
    }

    /// The proxy a call to `url` goes through; None is a direct connection.
    pub(crate) fn proxy_for(&self, url: &str) -> Option<ureq::Proxy> {
        let (authority, proxy) = self.proxy.as_ref()?;
        gate_core::catalogue::proxy_for(Some(authority), url).map(|_| proxy.clone())
    }
}

/// The client of the service's own calls: one agent that trusts Mozilla's roots and, when
/// given, extra roots as well, and the egress rule, which [`send`] applies to each request's own
/// URL. A call reaches each host it is sent to (an ACME directory's endpoints, a provider's
/// API) directly or through the proxy as that host requires, whatever host the client was made
/// for first.
#[derive(Debug, Clone)]
pub(crate) struct Client {
    agent: ureq::Agent,
    egress: Egress,
}

impl Client {
    pub fn new(extra_roots: &[CertificateDer<'static>], egress: &Egress) -> Self {
        Self {
            agent: agent(extra_roots),
            egress: egress.clone(),
        }
    }
}

fn agent(extra_roots: &[CertificateDer<'static>]) -> ureq::Agent {
    let roots = if extra_roots.is_empty() {
        ureq::tls::RootCerts::WebPki
    } else {
        let mut all: Vec<ureq::tls::Certificate<'static>> =
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned())
                .collect();
        all.extend(
            extra_roots
                .iter()
                .map(|c| ureq::tls::Certificate::from_der(c.as_ref()).to_owned()),
        );
        ureq::tls::RootCerts::new_with_certs(&all)
    };
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(crate::crypto())
        .build();
    ureq::Agent::config_builder()
        // Set always, here and on each request: left unset, ureq takes a proxy from ALL_PROXY,
        // HTTPS_PROXY or HTTP_PROXY.
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(concat!("vault-gate/", env!("CARGO_PKG_VERSION")))
        .tls_config(tls)
        .build()
        .into()
}

/// Send one request, directly or through the proxy as its URL requires. `what` names the call
/// in errors; `scrub` lists values (tokens in a URL) that must never appear in an error message.
pub(crate) fn send(
    client: &Client,
    what: &str,
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    scrub: &[&str],
) -> Result<Response> {
    let clean = |s: String| {
        scrub
            .iter()
            .filter(|t| !t.is_empty())
            .fold(s, |s, t| s.replace(t, "<redacted>"))
    };
    let mut b = ureq::http::Request::builder().method(method).uri(url);
    for (k, v) in headers {
        b = b.header(*k, *v);
    }
    let agent = &client.agent;
    let proxy = client.egress.proxy_for(url);
    let result = if body.is_empty() {
        b.body(())
            .map_err(|e| Error::Invalid(clean(format!("{what}: {e}"))))
            .and_then(|r| {
                let r = agent.configure_request(r).proxy(proxy).build();
                agent
                    .run(r)
                    .map_err(|e| Error::Backend(clean(format!("{what}: {e}"))))
            })
    } else {
        b.body(body.to_vec())
            .map_err(|e| Error::Invalid(clean(format!("{what}: {e}"))))
            .and_then(|r| {
                let r = agent.configure_request(r).proxy(proxy).build();
                agent
                    .run(r)
                    .map_err(|e| Error::Backend(clean(format!("{what}: {e}"))))
            })
    };
    let mut rsp = result?;
    let status = rsp.status().as_u16();
    let headers = rsp
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.as_str().to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    let body = if method.eq_ignore_ascii_case("HEAD") {
        Vec::new()
    } else {
        rsp.body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_to_vec()
            .map_err(|e| Error::Backend(clean(format!("{what}: reading the reply: {e}"))))?
    };
    Ok(Response {
        status,
        headers,
        body,
    })
}

/// Percent-encode a query value or path segment (RFC 3986 unreserved characters kept).
pub(crate) fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// `k=v&k=v` with each part encoded.
pub(crate) fn query(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", enc(k), enc(v)))
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::mock::{MockServer, Reply, recording_proxy};

    struct Token;
    impl gate_core::plugin::Secrets for Token {
        fn resolve(&self, _: &gate_core::config::SecretRef) -> Result<String> {
            Ok("token".into())
        }
    }

    /// A Cloudflare provider built from configuration, as the service builds it.
    fn cloudflare(api_url: &str, outbound_proxy: &str) -> Arc<dyn gate_core::plugin::DnsProvider> {
        let mut c = Config::default();
        c.dns.provider = "cloudflare".into();
        c.dns.credentials = Some(gate_core::config::SecretRef {
            item: "cf".into(),
            field: "password".into(),
        });
        c.dns.options.insert("api_url".into(), api_url.into());
        c.server.outbound_proxy = outbound_proxy.into();
        crate::dns::provider(&c, Arc::new(Token)).unwrap().unwrap()
    }

    /// Set in the child run of [`outbound_calls_ignore_the_environments_proxy`] to the stand-in
    /// server's URL and the recording proxy's `host:port`.
    const CHILD: &str = "VAULT_GATE_TEST_EGRESS_CHILD";

    /// With ALL_PROXY, HTTPS_PROXY and HTTP_PROXY all naming a proxy, the ACME and DNS provider
    /// client still goes directly: with no proxy configured, and to this host's loopback with
    /// one configured. The variables are set only in a child run of this test, never in this
    /// process.
    #[test]
    fn outbound_calls_ignore_the_environments_proxy() {
        if let Ok(v) = std::env::var(CHILD) {
            let (url, proxy) = v.split_once(' ').unwrap();
            let get = |egress: &Egress, path: &str| {
                let u = format!("{url}{path}");
                send(&Client::new(&[], egress), "test", "GET", &u, &[], &[], &[]).unwrap()
            };
            assert_eq!(get(&Egress::default(), "/direct").status, 200);
            assert_eq!(
                get(&Egress::through(Some(proxy)).unwrap(), "/loopback").status,
                200
            );
            // The provider APIs, built from configuration with and without a proxy set.
            let _ = cloudflare(url, "").set_txt("_acme-challenge.a.example.com", "v");
            let _ = cloudflare(url, &format!("http://{proxy}"))
                .set_txt("_acme-challenge.b.example.com", "v");
            return;
        }
        let srv = MockServer::start(|_| Reply::json(200, serde_json::json!({"result": []})));
        let (proxy, seen) = recording_proxy();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "http::tests::outbound_calls_ignore_the_environments_proxy",
            ])
            .env(CHILD, format!("{} {proxy}", srv.url))
            .env_remove("NO_PROXY")
            .env_remove("no_proxy");
        for name in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            child.env(name, format!("http://{proxy}"));
        }
        let ran = child.output().unwrap();
        assert!(
            ran.status.success(),
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        let paths: Vec<String> = srv.requests().into_iter().map(|r| r.path).collect();
        assert_eq!(paths[..2], ["/direct", "/loopback"], "{paths:?}");
        assert_eq!(
            paths.iter().filter(|p| p.starts_with("/zones?")).count(),
            2,
            "{paths:?}"
        );
        assert_eq!(seen.try_recv().ok(), None, "the proxy received a request");
    }

    /// The operator's `server.outbound_proxy` carries the calls to other hosts, for the client
    /// itself and for a provider built from configuration.
    #[test]
    fn outbound_calls_go_through_the_configured_proxy() {
        let (proxy, seen) = recording_proxy();
        let egress = Egress::through(Some(&proxy)).unwrap();
        let u = "https://acme.example.com/directory";
        assert!(send(&Client::new(&[], &egress), "test", "GET", u, &[], &[], &[]).is_err());
        let line = seen.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(line.trim_end(), "CONNECT acme.example.com:443 HTTP/1.1");
        let p = cloudflare("https://api.example.com", &format!("http://{proxy}"));
        assert!(p.set_txt("_acme-challenge.a.example.com", "v").is_err());
        let line = seen.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(line.trim_end(), "CONNECT api.example.com:443 HTTP/1.1");
    }

    /// One client reaches each URL as that URL requires, whichever it was used for first: the
    /// proxy for other hosts, this host's loopback directly (an ACME directory's endpoints may
    /// sit on another host than the directory).
    #[test]
    fn a_client_decides_the_proxy_for_each_url_it_sends_to() {
        let (proxy, seen) = recording_proxy();
        let srv = MockServer::start(|_| Reply::json(200, serde_json::json!({})));
        for first in [true, false] {
            let c = Client::new(&[], &Egress::through(Some(&proxy)).unwrap());
            let local = format!("{}/new-order", srv.url);
            if first {
                assert_eq!(
                    send(&c, "t", "POST", &local, &[], b"{}", &[])
                        .unwrap()
                        .status,
                    200
                );
            }
            let u = "https://ca.example.net/acme/new-account";
            assert!(send(&c, "t", "POST", u, &[], b"{}", &[]).is_err());
            let line = seen.recv_timeout(TIMEOUT).unwrap();
            assert_eq!(line.trim_end(), "CONNECT ca.example.net:443 HTTP/1.1");
            assert_eq!(
                send(&c, "t", "POST", &local, &[], b"{}", &[])
                    .unwrap()
                    .status,
                200
            );
        }
        assert_eq!(srv.requests().len(), 3);
        assert_eq!(
            seen.try_recv().ok(),
            None,
            "the proxy received a loopback call"
        );
    }

    #[test]
    fn encoding() {
        assert_eq!(enc("a b/c*"), "a%20b%2Fc%2A");
        assert_eq!(
            enc("_acme-challenge.example.com"),
            "_acme-challenge.example.com"
        );
        assert_eq!(
            query(&[("name", "x y"), ("type", "TXT")]),
            "name=x%20y&type=TXT"
        );
    }
}
