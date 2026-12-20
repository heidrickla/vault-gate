//! DuckDNS: one TXT record per subdomain, set and cleared through the update URL with the
//! account token. DuckDNS has no API for other record types or for reading records.

use gate_core::plugin::DnsProvider;
use gate_core::{Error, Result};

use super::{norm, unsupported};
use crate::http::{self, Egress, enc, query};
use crate::invalid;

pub(crate) const BASE: &str = "https://www.duckdns.org";

pub(crate) struct DuckDns {
    base: String,
    token: String,
    agent: http::Client,
    /// The value each subdomain's one TXT record holds for an order in progress.
    held: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl DuckDns {
    pub fn new(base: String, token: String, egress: &Egress) -> Self {
        Self {
            agent: http::Client::new(&[], egress),
            base,
            token,
            held: Default::default(),
        }
    }

    /// `_acme-challenge.myhost.duckdns.org` -> `myhost`.
    fn subdomain(fqdn: &str) -> Result<String> {
        let n = norm(fqdn);
        let n = n.strip_prefix("_acme-challenge.").unwrap_or(&n);
        let rest = n
            .strip_suffix(".duckdns.org")
            .ok_or_else(|| invalid(format!("{n} is not a duckdns.org name")))?;
        rest.rsplit('.')
            .next()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| invalid(format!("{n} has no DuckDNS subdomain")))
    }

    fn update(&self, pairs: &[(&str, &str)]) -> Result<()> {
        // The token has to go in the URL; it is scrubbed from any error message.
        let url = format!("{}/update?{}", self.base, query(pairs));
        let r = http::send(
            &self.agent,
            "duckdns",
            "GET",
            &url,
            &[],
            &[],
            &[&self.token, &enc(&self.token)],
        )?;
        if !r.ok() || !r.text().starts_with("OK") {
            return Err(Error::Backend(super::scrub(
                &format!(
                    "duckdns: update refused (HTTP {}: {})",
                    r.status,
                    r.snippet().lines().next().unwrap_or("")
                ),
                std::slice::from_ref(&self.token),
            )));
        }
        Ok(())
    }
}

impl DnsProvider for DuckDns {
    fn name(&self) -> &'static str {
        "duckdns"
    }

    fn set_txt(&self, fqdn: &str, value: &str) -> Result<String> {
        let sub = Self::subdomain(fqdn)?;
        // DuckDNS keeps one TXT value per subdomain, so a second value would replace the first
        // before the CA has checked it (a certificate for a name and its wildcard, or for two
        // names under one subdomain). Say so now rather than fail at the CA.
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.get(&sub).is_some_and(|v| v != value) {
            return Err(invalid(format!(
                "duckdns holds one TXT value per subdomain, and {sub}.duckdns.org already has one for this order: a certificate cannot cover a name and its wildcard, or two names under one subdomain"
            )));
        }
        self.update(&[
            ("domains", &sub),
            ("token", &self.token),
            ("txt", value),
            ("verbose", "true"),
        ])?;
        held.insert(sub, value.to_string());
        Ok(value.to_string())
    }

    fn clear_txt(&self, fqdn: &str, _id: &str) -> Result<()> {
        let sub = Self::subdomain(fqdn)?;
        self.held
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&sub);
        self.update(&[
            ("domains", &sub),
            ("token", &self.token),
            ("txt", ""),
            ("clear", "true"),
        ])
    }

    fn set_caa(&self, _fqdn: &str, _values: &[String]) -> Result<()> {
        Err(unsupported("duckdns", "setting CAA records"))
    }

    fn records(&self, _fqdn: &str, _rtype: &str) -> Result<Vec<String>> {
        Err(unsupported("duckdns", "reading records"))
    }

    fn check(&self, zone_hint: &str) -> Result<String> {
        let sub = Self::subdomain(zone_hint)?;
        Ok(format!(
            "duckdns: {sub}.duckdns.org; the token is checked when the first record is set"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{MockServer, Reply};

    #[test]
    fn requests() {
        let srv = MockServer::start(|req| {
            if req.query().contains("token=good") {
                Reply::text(200, "OK\n")
            } else {
                Reply::text(200, "KO")
            }
        });
        let d = DuckDns::new(srv.url.clone(), "good".into(), &Egress::default());
        d.set_txt("_acme-challenge.myhost.duckdns.org", "abc")
            .unwrap();
        d.clear_txt("_acme-challenge.myhost.duckdns.org", "abc")
            .unwrap();
        let reqs = srv.requests();
        assert_eq!(
            reqs[0].path,
            "/update?domains=myhost&token=good&txt=abc&verbose=true"
        );
        assert_eq!(
            reqs[1].path,
            "/update?domains=myhost&token=good&txt=&clear=true"
        );
        assert!(d.set_txt("_acme-challenge.example.com", "x").is_err());
        assert!(
            d.set_caa("myhost.duckdns.org", &[])
                .unwrap_err()
                .to_string()
                .contains("not supported by duckdns")
        );
        assert!(d.records("myhost.duckdns.org", "A").is_err());

        let bad = DuckDns::new(
            srv.url.clone(),
            "secret-token-value".into(),
            &Egress::default(),
        );
        let e = bad
            .set_txt("_acme-challenge.myhost.duckdns.org", "abc")
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("refused") && !e.contains("secret-token-value"),
            "{e}"
        );
        // An unreachable server's error does not carry the token either.
        let gone = DuckDns::new(
            "http://127.0.0.1:9".into(),
            "secret-token-value".into(),
            &Egress::default(),
        );
        let e = gone
            .set_txt("_acme-challenge.myhost.duckdns.org", "abc")
            .unwrap_err()
            .to_string();
        assert!(!e.contains("secret-token-value"), "{e}");
    }
}
